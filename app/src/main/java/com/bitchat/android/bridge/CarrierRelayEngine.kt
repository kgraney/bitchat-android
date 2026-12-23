package com.bitchat.android.bridge

import com.bitchat.android.nostr.NostrEvent
import com.bitchat.core.BoundedIdSet as CoreBoundedIdSet
import com.bitchat.core.BoundedRateTracker as CoreBoundedRateTracker
import com.bitchat.core.CarrierRelayConfig as CoreCarrierRelayConfig
import com.bitchat.core.CarrierRelayState as CoreCarrierRelayState
import com.bitchat.core.PendingDownlinkItem as CorePendingDownlinkItem
import com.bitchat.core.QueuedUplinkItem as CoreQueuedUplinkItem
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
 * Shared loop-prevention, uplink-queueing, and rate-limited downlink-drain engine used by both
 * [GatewayEngine] and [BridgeEngine], backed by Rust `CarrierRelayState` in `bitchat-core`
 * (formally verified by `CarrierBridgeSafety.tla` and Kani).
 *
 * Enforces the three cross-platform loop-prevention invariants:
 * 1. Events learned from a `FROM_*` mesh broadcast (`meshBroadcastEventIds`) are never
 *    re-published to relays, re-uplinked, or re-broadcast onto the mesh.
 * 2. Events this device published or uplinked (`publishedEventIds`) are never re-published or
 *    downlink-rebroadcast (no self-echo doubling BLE airtime).
 * 3. Each genuine inbound relay event is rebroadcast at most once (`rebroadcastEventIds`), marked
 *    only AFTER the broadcast is actually emitted so queue-overflow evictions remain retryable.
 */
internal class CarrierRelayEngine(
    private val config: Config,
    private val nowMs: () -> Long,
    private val scheduleTimer: (delayMs: Long, action: () -> Unit) -> Unit,
    private val jitterDelayMs: () -> Long = { 0L },
    private val isUplinkFresh: ((NostrEvent, Long) -> Boolean)? = null,
    private val isDownlinkFresh: ((NostrEvent, Long) -> Boolean)? = null
) {
    data class Config(
        val maxQueuedUplinks: Int = 20,
        val maxQueuedUplinksPerDepositor: Int = 5,
        val uplinkEventsPerMinutePerDepositor: Int = 10,
        val downlinkEventsPerMinute: Int = 30,
        val maxPendingDownlinks: Int = 30,
        val maxEventAgeMs: Long = 15L * 60 * 1000,
        val maxTrackedEventIds: Int = 512,
        val signatureAttemptsPerMinute: Int = 720
    )

    data class QueuedUplink(
        val depositor: String,
        val scope: String,
        val event: NostrEvent
    )

    data class PendingDownlink(
        val scope: String,
        val event: NostrEvent,
        val allowPublishedEvent: Boolean = false,
        val liveLocationToken: Long? = null
    )

    private val core = CoreCarrierRelayState(
        CoreCarrierRelayConfig(
            maxQueuedUplinks = config.maxQueuedUplinks.toUInt(),
            maxQueuedUplinksPerDepositor = config.maxQueuedUplinksPerDepositor.toUInt(),
            uplinkEventsPerMinutePerDepositor = config.uplinkEventsPerMinutePerDepositor.toUInt(),
            downlinkEventsPerMinute = config.downlinkEventsPerMinute.toUInt(),
            maxPendingDownlinks = config.maxPendingDownlinks.toUInt(),
            maxEventAgeMs = config.maxEventAgeMs.toULong(),
            maxTrackedEventIds = config.maxTrackedEventIds.toUInt(),
            signatureAttemptsPerMinute = config.signatureAttemptsPerMinute.toUInt()
        )
    )

    private var downlinkDrainScheduled = false
    private var downlinkDrainGeneration = 0L

    val queuedUplinkCount: Int get() = core.queuedUplinkCount().toInt()
    val pendingDownlinkCount: Int get() = core.pendingDownlinkCount().toInt()

    fun markMeshBroadcast(eventId: String): Boolean = core.markMeshBroadcast(eventId)
    fun hasMeshBroadcast(eventId: String): Boolean = core.hasMeshBroadcast(eventId)

    fun markPublished(eventId: String): Boolean = core.markPublished(eventId)
    fun hasPublished(eventId: String): Boolean = core.hasPublished(eventId)

    fun markRelayedDirected(eventId: String): Boolean = core.markRelayedDirected(eventId)
    fun isAlreadyRelayedOrKnown(eventId: String): Boolean = core.isAlreadyRelayedOrKnown(eventId)

    fun isFresh(event: NostrEvent): Boolean =
        core.isFresh(event.createdAt.toLong(), nowMs().coerceAtLeast(0L).toULong())

    fun isFreshForUplink(event: NostrEvent): Boolean =
        isUplinkFresh?.invoke(event, nowMs()) ?: isFresh(event)

    fun isFreshForDownlink(event: NostrEvent): Boolean =
        isDownlinkFresh?.invoke(event, nowMs()) ?: isFresh(event)

    fun isAlreadyHandledForUplink(eventId: String): Boolean =
        core.isAlreadyHandledForUplink(eventId)

    fun isAlreadyHandledForDownlink(
        eventId: String,
        allowPublishedEvent: Boolean = false
    ): Boolean = core.isAlreadyHandledForDownlink(eventId, allowPublishedEvent)

    fun allowUplinkDeposit(depositor: String): Boolean =
        core.allowUplinkDeposit(depositor, nowMs().coerceAtLeast(0L).toULong())

    fun allowSignatureAttempt(): Boolean =
        core.allowSignatureAttempt(nowMs().coerceAtLeast(0L).toULong())

    fun enqueueUplink(item: QueuedUplink): Boolean = core.enqueueUplink(
        CoreQueuedUplinkItem(
            depositor = item.depositor,
            scope = item.scope,
            eventId = item.event.id,
            createdAtSecs = item.event.createdAt.toLong(),
            eventJson = item.event.toJsonString()
        )
    )

    fun drainQueuedUplinks(publish: (QueuedUplink) -> Boolean) {
        val snapshot = core.takeQueuedUplinksForDrain()
        for (raw in snapshot) {
            val event = NostrEvent.fromJsonString(raw.eventJson) ?: continue
            if (!isFreshForUplink(event)) continue
            val item = QueuedUplink(raw.depositor, raw.scope, event)
            if (!publish(item)) {
                core.enqueueUplink(raw)
            }
        }
    }

    fun enqueueDownlink(
        scope: String,
        event: NostrEvent,
        useJitter: Boolean,
        allowPublishedEvent: Boolean = false,
        liveLocationToken: Long? = null,
        radioMessageIdHint: String? = null,
        shouldSuppressAtSend: (PendingDownlink) -> Boolean = { false },
        emitBroadcast: (PendingDownlink) -> Boolean
    ) {
        val queued = core.enqueueDownlink(
            CorePendingDownlinkItem(
                scope = scope,
                eventId = event.id,
                createdAtSecs = event.createdAt.toLong(),
                eventJson = event.toJsonString(),
                allowPublishedEvent = allowPublishedEvent,
                liveLocationToken = liveLocationToken,
                radioMessageIdHint = radioMessageIdHint
            )
        )
        if (!queued) return
        if (useJitter) {
            scheduleDownlinkDrainIfNeeded(useJitter = true, shouldSuppressAtSend, emitBroadcast)
        } else {
            drainPendingDownlinks(shouldSuppressAtSend, emitBroadcast)
        }
    }

    fun removePendingDownlinksByRadioHint(stableMessageId: String) {
        core.removePendingDownlinksByRadioHint(stableMessageId)
    }

    fun drainPendingDownlinks(
        shouldSuppressAtSend: (PendingDownlink) -> Boolean = { false },
        emitBroadcast: (PendingDownlink) -> Boolean
    ) {
        while (true) {
            val raw = core.popNextDownlink(nowMs().coerceAtLeast(0L).toULong()) ?: break
            val event = NostrEvent.fromJsonString(raw.eventJson) ?: continue
            val item = PendingDownlink(
                scope = raw.scope,
                event = event,
                allowPublishedEvent = raw.allowPublishedEvent,
                liveLocationToken = raw.liveLocationToken
            )
            if (!isFreshForDownlink(event)) continue
            if (shouldSuppressAtSend(item)) continue
            if (emitBroadcast(item)) {
                core.recordDownlinkEmitted(event.id, nowMs().coerceAtLeast(0L).toULong())
            }
        }
        scheduleDownlinkDrainIfNeeded(useJitter = false, shouldSuppressAtSend, emitBroadcast)
    }

    private fun scheduleDownlinkDrainIfNeeded(
        useJitter: Boolean,
        shouldSuppressAtSend: (PendingDownlink) -> Boolean,
        emitBroadcast: (PendingDownlink) -> Boolean
    ) {
        if (core.pendingDownlinkCount() == 0u || downlinkDrainScheduled) return
        val delayMs = if (useJitter) {
            jitterDelayMs().coerceAtLeast(1L)
        } else {
            core.nextDownlinkDrainDelayMs(nowMs().coerceAtLeast(0L).toULong())?.toLong() ?: return
        }
        downlinkDrainScheduled = true
        val gen = ++downlinkDrainGeneration
        scheduleTimer(delayMs) {
            if (gen != downlinkDrainGeneration) return@scheduleTimer
            downlinkDrainScheduled = false
            drainPendingDownlinks(shouldSuppressAtSend, emitBroadcast)
        }
    }

    fun clearPendingDownlinks() {
        core.clearPendingDownlinks()
        downlinkDrainScheduled = false
        downlinkDrainGeneration++
    }

    fun clearQueuesAndRateState() {
        core.clearQueuesAndRateState()
        downlinkDrainScheduled = false
        downlinkDrainGeneration++
    }

    fun resetAll() {
        core.resetAll()
        downlinkDrainScheduled = false
        downlinkDrainGeneration++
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
