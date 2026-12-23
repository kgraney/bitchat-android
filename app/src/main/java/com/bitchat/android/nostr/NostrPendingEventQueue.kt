package com.bitchat.android.nostr

import com.bitchat.core.PendingEventQueue

/**
 * Thread-safe bounded queue of relay deliveries awaiting a usable WebSocket, backed by shared
 * Rust `bitchat-core`'s [PendingEventQueue].
 *
 * Queue entries have a local ID rather than using the Nostr event ID: the same signed event may be
 * intentionally published more than once with different relay sets or privacy provenance.
 */
internal class NostrPendingEventQueue(
    private val capacity: Int,
    private val monotonicClockMs: () -> Long = { System.nanoTime() / 1_000_000L }
) {
    init {
        require(capacity > 0)
    }

    data class Delivery(
        val queueId: Long,
        val event: NostrEvent,
        val liveLocationToken: Long?,
        val owner: String? = null,
        val deliveryGuard: (() -> Boolean)? = null
    )

    private val lock = Any()
    private val core = PendingEventQueue(capacity = capacity.toUInt(), maxRetries = 3u)
    private val guards = HashMap<Long, () -> Boolean>()

    fun enqueue(
        event: NostrEvent,
        relayUrls: Collection<String>,
        liveLocationToken: Long?,
        owner: String? = null,
        deliveryGuard: (() -> Boolean)? = null,
        expiresAtMonoMs: Long? = null
    ): Long? {
        return synchronized(lock) {
            val result = core.enqueue(
                event = event.toCoreEvent(),
                relayKeys = relayUrls.toList(),
                encodedMessage = null,
                liveLocationToken = liveLocationToken,
                requiresLocationAuthorization = false,
                owner = owner,
                nowMs = monotonicClockMs().toOrderedULong(),
                expiresAtMs = expiresAtMonoMs?.toOrderedULong()
            )
            result.droppedQueueIds.forEach { guards.remove(it.toLong()) }
            val queueId = result.queueId?.toLong() ?: return null
            if (deliveryGuard != null) {
                guards[queueId] = deliveryGuard
            }
            queueId
        }
    }

    fun pendingForRelay(relayUrl: String): List<Delivery> = synchronized(lock) {
        val batch = core.pendingForRelay(relayUrl, monotonicClockMs().toOrderedULong())
        batch.expiredQueueIds.forEach { guards.remove(it.toLong()) }
        batch.deliveries.map { item ->
            val queueId = item.queueId.toLong()
            Delivery(
                queueId = queueId,
                event = item.event.toAndroidEvent(),
                liveLocationToken = item.liveLocationToken,
                owner = item.owner,
                deliveryGuard = guards[queueId]
            )
        }
    }

    fun hasPendingFor(relayUrl: String): Boolean = synchronized(lock) {
        core.hasPendingFor(relayUrl, monotonicClockMs().toOrderedULong())
    }

    fun markDelivered(queueId: Long, relayUrl: String) {
        synchronized(lock) {
            if (core.markDelivered(queueId.toULong(), relayUrl)) {
                guards.remove(queueId)
            }
        }
    }

    fun remove(queueId: Long) {
        synchronized(lock) {
            core.remove(queueId.toULong())
            guards.remove(queueId)
        }
    }

    fun removeByOwner(owner: String) {
        synchronized(lock) {
            core.removeByOwner(owner).forEach { guards.remove(it.toLong()) }
        }
    }

    /** Removes [relayUrl] from pending deliveries owned by any owner in [owners]. */
    fun removeRelayForOwners(relayUrl: String, owners: Set<String>) {
        if (owners.isEmpty()) return
        synchronized(lock) {
            core.removeRelayForOwners(relayUrl, owners.toList()).forEach { guards.remove(it.toLong()) }
        }
    }

    fun removeLiveLocationEvents() {
        synchronized(lock) {
            core.removeLiveLocationEvents().forEach { guards.remove(it.toLong()) }
        }
    }

    fun clear() {
        synchronized(lock) {
            core.clear()
            guards.clear()
        }
    }

    internal fun size(): Int = synchronized(lock) {
        core.len(monotonicClockMs().toOrderedULong()).toInt()
    }

    /** Order-preserving bijection from signed monotonic [Long] (which may be negative) to [ULong]. */
    private fun Long.toOrderedULong(): ULong = (this xor Long.MIN_VALUE).toULong()
}
