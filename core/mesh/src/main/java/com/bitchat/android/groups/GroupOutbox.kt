package com.bitchat.android.groups

import com.bitchat.core.GroupOutboxEntry as CoreGroupOutboxEntry
import com.bitchat.core.GroupOutboxMessageKey as CoreGroupOutboxMessageKey
import com.bitchat.core.GroupOutboxPruneSpec as CoreGroupOutboxPruneSpec
import com.bitchat.core.GroupOutboxQueue as CoreGroupOutboxQueue
import com.bitchat.core.OutboxWaitingMember as CoreOutboxWaitingMember

/** A sealed message that some members may not have received yet. */
data class OutboxMessage(
    val conversationID: String,
    val messageID: String,
    val epoch: Long,
    val payload: SealedPayload,
    /** Failed relay attempts for each member still waiting, by fingerprint. */
    val waiting: Map<String, Int>,
    val sentOverMesh: Boolean,
    val confirmedByRelay: Boolean,
    val createdAtMs: Long
) {
    /** True when nothing suggests that any member received it. */
    val isUndelivered: Boolean get() = !sentOverMesh && !confirmedByRelay
}

class SealedPayload(val bytes: ByteArray) {
    override fun equals(other: Any?) = other is SealedPayload && bytes.contentEquals(other.bytes)
    override fun hashCode() = bytes.contentHashCode()
}

/**
 * Durable queue of outgoing group messages. Holds ciphertext only, for at most a day.
 *
 * Queue caps, retry counting, and expiry/epoch/membership pruning are backed by shared Rust
 * `bitchat-core` (`GroupOutboxQueue`).
 */
class GroupOutbox(private val vault: GroupVault) {
    private val core = CoreGroupOutboxQueue()
    var messages: List<OutboxMessage> = emptyList()
        private set
    private var isLoaded = false

    fun load(): Boolean {
        if (isLoaded) return true
        val restored = when (val contents = vault.load()) {
            is GroupVault.Contents.Data -> GroupStorageCoding.decodeOutbox(contents.bytes)
            GroupVault.Contents.Empty -> emptyList()
            GroupVault.Contents.Unavailable -> return false
        }
        isLoaded = true
        core.prependRestored(restored.map(::toCore))
        messages = core.entries().map(::fromCore)
        return true
    }

    fun add(message: OutboxMessage): List<OutboxMessage> {
        val dropped = core.add(toCore(message)).map(::fromCore)
        syncAndPersist()
        return dropped
    }

    fun markSentOverMesh(sent: Set<OutboxMessage>) {
        if (sent.isEmpty()) return
        val keys = sent.map { CoreGroupOutboxMessageKey(it.conversationID, it.messageID) }
        if (core.markSentOverMesh(keys)) {
            syncAndPersist()
        }
    }

    fun find(conversationID: String, messageID: String): OutboxMessage? =
        core.find(conversationID, messageID)?.let(::fromCore)

    /**
     * Records a relay's answer for one member and returns the updated message. It leaves the
     * queue when nobody is waiting for it any more.
     */
    fun recordRelayResult(
        message: OutboxMessage,
        fingerprint: String,
        accepted: Boolean
    ): OutboxMessage {
        if (fingerprint !in message.waiting) return message
        val result = core.recordRelayResult(
            conversationId = message.conversationID,
            messageId = message.messageID,
            fingerprint = fingerprint,
            accepted = accepted
        ) ?: return message
        syncAndPersist()
        return fromCore(result.updated)
    }

    /**
     * Drops messages nobody can use any more: too old, sealed with a replaced key, or addressed
     * only to people who have left.
     */
    fun prune(nowMs: Long, recordFor: (String) -> GroupRecord?): List<OutboxMessage> {
        val activeGroups = messages
            .map { it.conversationID }
            .distinct()
            .mapNotNull { cid ->
                val group = recordFor(cid)?.group ?: return@mapNotNull null
                CoreGroupOutboxPruneSpec(
                    conversationId = cid,
                    epoch = group.epoch.toUInt(),
                    memberFingerprints = group.members.map { it.fingerprint }
                )
            }
        val dropped = core.prune(nowMs.coerceAtLeast(0L).toULong(), activeGroups).map(::fromCore)
        syncAndPersist()
        return dropped
    }

    fun removeGroup(conversationID: String): List<OutboxMessage> {
        val dropped = core.removeGroup(conversationID).map(::fromCore)
        syncAndPersist()
        return dropped
    }

    fun wipe(): Boolean {
        core.clear()
        messages = emptyList()
        isLoaded = true
        return vault.wipe()
    }

    private fun syncAndPersist() {
        val next = core.entries().map(::fromCore)
        if (next == messages) return
        messages = next
        // A failed write costs at most a repeated delivery, which receivers ignore by message ID.
        if (isLoaded) vault.save(GroupStorageCoding.encodeOutbox(next))
    }

    companion object {
        const val MAX_PER_GROUP = 100
        const val MAX_TOTAL = 400
        const val MAX_TOTAL_BYTES = 4 * 1024 * 1024
        const val MAX_AGE_MS = 24 * 60 * 60 * 1000L

        internal fun toCoreEntry(message: OutboxMessage): CoreGroupOutboxEntry = CoreGroupOutboxEntry(
            conversationId = message.conversationID,
            messageId = message.messageID,
            epoch = message.epoch.toUInt(),
            payload = message.payload.bytes,
            waiting = message.waiting.entries.map { (fp, attempts) ->
                CoreOutboxWaitingMember(fp, attempts.coerceAtLeast(0).toUInt())
            },
            sentOverMesh = message.sentOverMesh,
            confirmedByRelay = message.confirmedByRelay,
            createdAtMs = message.createdAtMs.coerceAtLeast(0L).toULong()
        )

        internal fun fromCoreEntry(entry: CoreGroupOutboxEntry): OutboxMessage = OutboxMessage(
            conversationID = entry.conversationId,
            messageID = entry.messageId,
            epoch = entry.epoch.toLong(),
            payload = SealedPayload(entry.payload),
            waiting = entry.waiting.associate { it.fingerprint to it.failedAttempts.toInt() },
            sentOverMesh = entry.sentOverMesh,
            confirmedByRelay = entry.confirmedByRelay,
            createdAtMs = entry.createdAtMs.toLong()
        )
    }

    private fun toCore(message: OutboxMessage): CoreGroupOutboxEntry = toCoreEntry(message)

    private fun fromCore(entry: CoreGroupOutboxEntry): OutboxMessage = fromCoreEntry(entry)
}
