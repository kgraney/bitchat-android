package com.bitchat.android.bridge

import com.bitchat.core.BoundedIdSet as CoreBoundedIdSet
import com.bitchat.core.BoundedRateTracker as CoreBoundedRateTracker
import com.bitchat.core.TokenBucketLimiter as CoreTokenBucketLimiter
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.channels.Channel

/**
 * Insertion-ordered bounded ID set backed by shared Rust `bitchat-core`.
 */
internal class BoundedIdSet(capacity: Int) {
    init {
        require(capacity > 0) { "capacity must be positive" }
    }

    private val core = CoreBoundedIdSet(capacity.toUInt())

    /** Inserts [id]. Returns false if already present. */
    fun add(id: String): Boolean = core.add(id)

    fun contains(id: String): Boolean = core.contains(id)

    fun clear() = core.clear()

    val size: Int get() = core.size().toInt()
}

/**
 * Per-key sliding-window rate limiter with a hard cap on distinct keys, backed by `bitchat-core`.
 */
internal class BoundedRateTracker(
    maxEventsPerWindow: Int,
    windowMs: Long = 60_000L,
    maxTrackedKeys: Int = 512
) {
    private val core = CoreBoundedRateTracker(
        maxEventsPerWindow = maxEventsPerWindow.coerceAtLeast(0).toUInt(),
        windowMs = windowMs.coerceAtLeast(0L).toULong(),
        maxTrackedKeys = maxTrackedKeys.coerceAtLeast(1).toUInt()
    )

    fun allow(key: String, nowMs: Long): Boolean =
        core.allow(key, nowMs.coerceAtLeast(0L).toULong())

    fun clear() = core.clear()

    internal val trackedKeyCount: Int get() = core.trackedKeyCount().toInt()
}

/**
 * Token bucket bounding expensive Schnorr signature verifications, backed by `bitchat-core`.
 */
internal class TokenBucketLimiter(capacityPerMinute: Int) {
    private val core = CoreTokenBucketLimiter(capacityPerMinute.coerceAtLeast(0).toUInt())

    fun allow(nowMs: Long): Boolean = core.allow(nowMs.coerceAtLeast(0L).toULong())

    fun reset() = core.reset()
}

/**
 * Tracks a single logical relay subscription while assigning a fresh monotonic wire ID on every
 * replacement. Out-of-order asynchronous `CLOSE` frames can only affect retired generations.
 */
internal class RelaySubscriptionSlot(private val idPrefix: String) {
    private var generation = 0L
    private var activeId: String? = null

    val isOpen: Boolean get() = activeId != null

    fun replace(close: (String) -> Unit, open: (String) -> Unit): String {
        activeId?.let(close)
        val replacement = "$idPrefix-${++generation}"
        activeId = replacement
        try {
            open(replacement)
        } catch (t: Throwable) {
            activeId = null
            throw t
        }
        return replacement
    }

    fun close(close: (String) -> Unit) {
        val id = activeId ?: return
        activeId = null
        close(id)
    }
}

/**
 * Bounded, byte-accounted FIFO admission queue for inbound `NOSTR_CARRIER` packets.
 *
 * Ensures sustained carrier floods cannot grow pending payloads beyond [maxPackets] or
 * [maxBytes] even when carriers arrive faster than the serial bridge runtime drains them.
 */
internal class BoundedCarrierQueue<T>(
    private val maxPackets: Int = 64,
    private val maxBytes: Int = 256 * 1024,
    private val onDrop: ((T) -> Unit)? = null
) {
    init {
        require(maxPackets > 0) { "maxPackets must be positive" }
        require(maxBytes > 0) { "maxBytes must be positive" }
    }

    private data class Entry<T>(val item: T, val bytes: Int)

    private val channel = Channel<Entry<T>>(capacity = maxPackets)
    private val pendingBytes = AtomicInteger(0)

    val currentPendingBytes: Int
        get() = pendingBytes.get()

    fun tryEnqueue(item: T, payloadBytes: Int): Boolean {
        val bytes = payloadBytes.coerceAtLeast(1)
        if (!tryReserveBytes(bytes)) return false
        val sent = channel.trySend(Entry(item, bytes)).isSuccess
        if (!sent) {
            pendingBytes.addAndGet(-bytes)
            return false
        }
        return true
    }

    suspend fun receive(): T {
        val entry = channel.receive()
        pendingBytes.addAndGet(-entry.bytes)
        return entry.item
    }

    fun clear() {
        while (true) {
            val dropped = channel.tryReceive().getOrNull() ?: break
            pendingBytes.addAndGet(-dropped.bytes)
            onDrop?.invoke(dropped.item)
        }
    }

    private fun tryReserveBytes(bytes: Int): Boolean {
        while (true) {
            val current = pendingBytes.get()
            if (current + bytes > maxBytes) return false
            if (pendingBytes.compareAndSet(current, current + bytes)) return true
        }
    }
}
