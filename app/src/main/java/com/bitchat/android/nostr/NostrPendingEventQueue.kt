package com.bitchat.android.nostr

import com.bitchat.core.PendingEventQueue

/**
 * Thread-safe bounded queue of relay deliveries awaiting a usable WebSocket, backed by shared
 * Rust `bitchat-core`'s [PendingEventQueue] (including in-flight write rescue on disconnect).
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
        val deliveryGuard: (() -> Boolean)? = null,
        val enqueuedAtMonoMs: Long = 0L,
        val expiresAtMonoMs: Long? = null,
        val retryCount: Int = 0,
        val requiresLocationAuthorization: Boolean = liveLocationToken != null
    )

    private data class DeliveryMeta(
        val liveLocationToken: Long?,
        val owner: String?,
        val deliveryGuard: (() -> Boolean)?,
        val expiresAtMonoMs: Long?
    )

    private data class InFlightRecord(
        val connectionId: Long,
        val meta: DeliveryMeta
    )

    private val lock = Any()
    private val core = PendingEventQueue(capacity = capacity.toUInt(), maxRetries = 3u)
    private val metaByQueueId = HashMap<Long, DeliveryMeta>()
    private val inFlightRecords = HashMap<Pair<String, String>, InFlightRecord>()
    private val rescuedMeta = HashMap<Pair<String, String>, DeliveryMeta>()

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
                requiresLocationAuthorization = liveLocationToken != null,
                owner = owner,
                nowMs = monotonicClockMs().toOrderedULong(),
                expiresAtMs = expiresAtMonoMs?.toOrderedULong()
            )
            result.droppedQueueIds.forEach { metaByQueueId.remove(it.toLong()) }
            val queueId = result.queueId?.toLong() ?: return null
            metaByQueueId[queueId] = DeliveryMeta(
                liveLocationToken = liveLocationToken,
                owner = owner,
                deliveryGuard = deliveryGuard,
                expiresAtMonoMs = expiresAtMonoMs
            )
            queueId
        }
    }

    fun pendingForRelay(relayUrl: String): List<Delivery> = synchronized(lock) {
        val batch = core.pendingForRelay(relayUrl, monotonicClockMs().toOrderedULong())
        batch.expiredQueueIds.forEach { metaByQueueId.remove(it.toLong()) }
        batch.deliveries.map { item ->
            val queueId = item.queueId.toLong()
            val meta = metaByQueueId[queueId] ?: rescuedMeta[item.event.id to relayUrl]
            val resolvedToken = item.liveLocationToken ?: meta?.liveLocationToken
            Delivery(
                queueId = queueId,
                event = item.event.toAndroidEvent(),
                liveLocationToken = resolvedToken,
                owner = item.owner ?: meta?.owner,
                deliveryGuard = meta?.deliveryGuard,
                enqueuedAtMonoMs = item.enqueuedAtMs.fromOrderedULong(),
                expiresAtMonoMs = meta?.expiresAtMonoMs,
                retryCount = item.retryCount.toInt(),
                requiresLocationAuthorization = item.requiresLocationAuthorization || resolvedToken != null
            )
        }
    }

    fun hasPendingFor(relayUrl: String): Boolean = synchronized(lock) {
        core.hasPendingFor(relayUrl, monotonicClockMs().toOrderedULong())
    }

    fun hasInFlightFor(relayUrl: String): Boolean = synchronized(lock) {
        core.hasInFlightFor(relayUrl)
    }

    fun markDelivered(queueId: Long, relayUrl: String) {
        synchronized(lock) {
            if (core.markDelivered(queueId.toULong(), relayUrl)) {
                metaByQueueId.remove(queueId)
            }
        }
    }

    /**
     * Records a fire-and-forget socket write so that if the connection drops before NIP-01 `OK`
     * arrives, [requeueInFlightForConnection] can rescue it back into the pending queue.
     */
    fun recordInFlightWrite(
        event: NostrEvent,
        encodedMessage: String,
        relayUrl: String,
        connectionId: Long,
        liveLocationToken: Long? = null,
        owner: String? = null,
        deliveryGuard: (() -> Boolean)? = null,
        enqueuedAtMonoMs: Long = monotonicClockMs(),
        expiresAtMonoMs: Long? = null,
        retryCount: Int = 0
    ): ULong = synchronized(lock) {
        val key = event.id to relayUrl
        rescuedMeta.remove(key)
        val token = core.recordInFlightWrite(
            event = event.toCoreEvent(),
            encodedMessage = encodedMessage,
            relayKey = relayUrl,
            connectionId = connectionId.toULong(),
            requiresLocationAuthorization = liveLocationToken != null,
            enqueuedAtMs = enqueuedAtMonoMs.toOrderedULong(),
            expiresAtMs = expiresAtMonoMs?.toOrderedULong(),
            retryCount = retryCount.coerceAtLeast(0).toUInt()
        )
        inFlightRecords[key] = InFlightRecord(
            connectionId = connectionId,
            meta = DeliveryMeta(
                liveLocationToken = liveLocationToken,
                owner = owner,
                deliveryGuard = deliveryGuard,
                expiresAtMonoMs = expiresAtMonoMs
            )
        )
        token
    }

    fun finishInFlightWrite(
        eventId: String,
        relayUrl: String,
        writeToken: ULong,
        succeeded: Boolean,
        poolStillTracked: Boolean,
        locationAuthorized: Boolean
    ): Boolean = synchronized(lock) {
        val key = eventId to relayUrl
        val rescued = core.finishInFlightWrite(
            eventId = eventId,
            relayKey = relayUrl,
            writeToken = writeToken,
            succeeded = succeeded,
            poolStillTracked = poolStillTracked,
            locationAuthorized = locationAuthorized,
            nowMs = monotonicClockMs().toOrderedULong()
        )
        val record = inFlightRecords.remove(key)
        if (rescued && record != null) {
            rescuedMeta[key] = record.meta
        }
        rescued
    }

    fun requeueInFlightForConnection(
        relayUrl: String,
        connectionId: Long,
        poolStillTracked: Boolean,
        locationAuthorized: Boolean
    ): Int = synchronized(lock) {
        val requeued = core.requeueInFlightForConnection(
            relayKey = relayUrl,
            connectionId = connectionId.toULong(),
            poolStillTracked = poolStillTracked,
            locationAuthorized = locationAuthorized,
            nowMs = monotonicClockMs().toOrderedULong()
        ).toInt()
        val iterator = inFlightRecords.entries.iterator()
        while (iterator.hasNext()) {
            val (key, record) = iterator.next()
            if (key.second == relayUrl && record.connectionId == connectionId) {
                iterator.remove()
                if (requeued > 0 && poolStillTracked &&
                    (record.meta.liveLocationToken == null || locationAuthorized)
                ) {
                    rescuedMeta[key] = record.meta
                }
            }
        }
        requeued
    }

    fun resolveFireAndForgetOk(eventId: String, relayUrl: String, accepted: Boolean) {
        synchronized(lock) {
            val key = eventId to relayUrl
            inFlightRecords.remove(key)
            if (accepted) {
                rescuedMeta.remove(key)
            }
            core.resolveFireAndForgetOk(eventId, relayUrl, accepted).forEach { completedId ->
                metaByQueueId.remove(completedId.toLong())
            }
        }
    }

    fun remove(queueId: Long) {
        synchronized(lock) {
            core.remove(queueId.toULong())
            metaByQueueId.remove(queueId)
        }
    }

    fun removeByOwner(owner: String) {
        synchronized(lock) {
            core.removeByOwner(owner).forEach { metaByQueueId.remove(it.toLong()) }
            val inFlightIter = inFlightRecords.entries.iterator()
            while (inFlightIter.hasNext()) {
                val (key, record) = inFlightIter.next()
                if (record.meta.owner == owner) {
                    inFlightIter.remove()
                    core.resolveFireAndForgetOk(key.first, key.second, accepted = true).forEach {
                        metaByQueueId.remove(it.toLong())
                    }
                }
            }
            val rescuedIter = rescuedMeta.entries.iterator()
            while (rescuedIter.hasNext()) {
                val (key, meta) = rescuedIter.next()
                if (meta.owner == owner) {
                    rescuedIter.remove()
                    core.resolveFireAndForgetOk(key.first, key.second, accepted = true).forEach {
                        metaByQueueId.remove(it.toLong())
                    }
                }
            }
        }
    }

    /** Removes [relayUrl] from pending deliveries owned by any owner in [owners]. */
    fun removeRelayForOwners(relayUrl: String, owners: Set<String>) {
        if (owners.isEmpty()) return
        synchronized(lock) {
            core.removeRelayForOwners(relayUrl, owners.toList()).forEach { metaByQueueId.remove(it.toLong()) }
            val inFlightIter = inFlightRecords.entries.iterator()
            while (inFlightIter.hasNext()) {
                val (key, record) = inFlightIter.next()
                val entryOwner = record.meta.owner ?: ""
                if (key.second == relayUrl && entryOwner in owners) {
                    inFlightIter.remove()
                    core.resolveFireAndForgetOk(key.first, key.second, accepted = true).forEach {
                        metaByQueueId.remove(it.toLong())
                    }
                }
            }
            val rescuedIter = rescuedMeta.entries.iterator()
            while (rescuedIter.hasNext()) {
                val (key, meta) = rescuedIter.next()
                val entryOwner = meta.owner ?: ""
                if (key.second == relayUrl && entryOwner in owners) {
                    rescuedIter.remove()
                    core.resolveFireAndForgetOk(key.first, key.second, accepted = true).forEach {
                        metaByQueueId.remove(it.toLong())
                    }
                }
            }
        }
    }

    fun removeRelay(relayUrl: String) {
        synchronized(lock) {
            core.removeRelay(relayUrl).forEach { metaByQueueId.remove(it.toLong()) }
            inFlightRecords.entries.removeIf { it.key.second == relayUrl }
            rescuedMeta.entries.removeIf { it.key.second == relayUrl }
        }
    }

    fun removeLiveLocationEvents() {
        synchronized(lock) {
            core.removeLiveLocationEvents().forEach { metaByQueueId.remove(it.toLong()) }
            inFlightRecords.entries.removeIf { it.value.meta.liveLocationToken != null }
            rescuedMeta.entries.removeIf { it.value.liveLocationToken != null }
        }
    }

    fun clear() {
        synchronized(lock) {
            core.clear()
            metaByQueueId.clear()
            inFlightRecords.clear()
            rescuedMeta.clear()
        }
    }

    internal fun size(): Int = synchronized(lock) {
        core.len(monotonicClockMs().toOrderedULong()).toInt()
    }

    /** Order-preserving bijection from signed monotonic [Long] (which may be negative) to [ULong]. */
    private fun Long.toOrderedULong(): ULong = (this xor Long.MIN_VALUE).toULong()

    private fun ULong.fromOrderedULong(): Long = this.toLong() xor Long.MIN_VALUE
}
