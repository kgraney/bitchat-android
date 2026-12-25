package com.bitchat.android.groups

import com.bitchat.core.GroupKeyAttempt
import com.bitchat.core.GroupKeyDeliveryTracker as CoreGroupKeyDeliveryTracker
import com.bitchat.core.GroupKeyRecipient
import com.bitchat.core.KeyAttemptGate
import com.bitchat.core.KeyAttemptOutcome
import com.bitchat.core.PendingKeyDeliveryKind
import java.security.SecureRandom

/**
 * Gets the current group state to every member who is owed it.
 *
 * A member stays owed, across restarts, until the state was sent over an authenticated mesh
 * session or a relay accepted it. Relay attempts back off separately for each member and state,
 * and start afresh after a reconnect.
 *
 * Nothing confirms delivery over the mesh. A link can drop while a state is on its way, and a
 * session can be replaced while it is being read. A member who then sees a message they cannot
 * open asks for the state until they have it, and each new request is answered. People who were
 * removed learn it the same way. As a shortcut, members who come back into range also get the
 * current state again over the mesh.
 */
internal class GroupKeyDelivery(
    private val store: GroupStore,
    private val environment: GroupEnvironment
) {
    /**
     * In-flight/backoff attempt FSM, generation fencing, key-sync rate limits, reconnect replay
     * cooldowns, and bounded remembered-removals LRU all live in shared Rust `bitchat-core`.
     */
    private val tracker = CoreGroupKeyDeliveryTracker()
    private var timer: GroupEnvironment.Cancellable? = null
    private var timerAtMs = Long.MAX_VALUE

    /** Everyone with a relay attempt in the tracker, so it can be dropped once nothing is owed. */
    private val attempted = mutableSetOf<GroupKeyRecipient>()

    /** Sends the state to everyone who is owed it, over every transport that works right now. */
    fun flush(conversationID: String? = null) {
        forgetSettled()
        val records = conversationID?.let { listOfNotNull(store.record(it)) }
            ?: store.records.toList()
        records.forEach { record ->
            if (record.pending.isNotEmpty()) send(record, record.pending)
        }
    }

    fun onPeerConnected(fingerprint: String) {
        store.records.toList().forEach { record ->
            if (!record.group.isMember(fingerprint)) return@forEach
            val kind = record.pending[fingerprint]
            if (kind != null) send(record, mapOf(fingerprint to kind))
            else replay(record, fingerprint)
        }
    }

    fun onRelaysDisconnected() {
        tracker.onRelayDisconnected()
        timer?.cancel()
        timer = null
        timerAtMs = Long.MAX_VALUE
    }

    fun removeGroup(conversationID: String) {
        tracker.removeGroup(conversationID)
        attempted.removeAll { it.conversationId == conversationID }
    }

    /**
     * The debt can also end without a delivery: the member left, another admin took over, or a
     * state from someone else settled it. Their retry times would otherwise stay due forever.
     */
    private fun forgetSettled() {
        attempted.removeAll { recipient ->
            val isOwed = store.record(recipient.conversationId)
                ?.pending?.containsKey(recipient.fingerprint) == true
            if (!isOwed) tracker.onPendingCleared(recipient)
            !isOwed
        }
    }

    /**
     * Answers a member who saw a message they could not open. Each new request gets an answer,
     * because the previous answer may have been lost. Their senders control how many requests
     * they make, so answers are limited well above what members send on their own.
     */
    fun onKeySyncRequest(request: GroupKeySyncRequest, senderFingerprint: String) {
        if (senderFingerprint != request.requesterFingerprint) return
        val record = store.record(GroupIds.peerID(request.groupID)) ?: return
        if (environment.isBlocked(senderFingerprint) || !isAdmin(record)) return
        val recipient = GroupKeyRecipient(record.group.peerID, senderFingerprint)
        val member = record.group.member(senderFingerprint)
        if (member == null) {
            // Someone we removed who missed the notice.
            val former = tracker.lookupRemoved(recipient)?.let(GroupMember::fromCore) ?: return
            if (request.verify(former.signingKey) && mayAnswer(recipient, request)) {
                sendRemovalNotice(former, record)
            }
            return
        }
        if (request.currentEpoch > record.group.epoch) return
        if (!request.verify(member.signingKey) || !mayAnswer(recipient, request)) return
        val owed = if (senderFingerprint in record.pending) {
            record
        } else {
            store.recordPendingKeyDeliveries(
                conversationID = record.group.peerID,
                fingerprints = listOf(senderFingerprint),
                kind = PendingState.KEY_UPDATE,
                epoch = record.group.epoch
            ) ?: return
        }
        send(owed, owed.pending.filterKeys { it == senderFingerprint })
    }

    /**
     * Tells a removed member that they are out. The notice carries a random throwaway key: they
     * must be able to verify the roster without learning the new group key.
     */
    fun notifyRemoved(member: GroupMember, record: GroupRecord) {
        tracker.rememberRemoval(
            GroupKeyRecipient(record.group.peerID, member.fingerprint),
            member.toCore()
        )
        sendRemovalNotice(member, record)
    }

    private fun sendRemovalNotice(member: GroupMember, record: GroupRecord) {
        if (!isAdmin(record) || record.group.isMember(member.fingerprint)) {
            tracker.forgetRemoved(GroupKeyRecipient(record.group.peerID, member.fingerprint))
            return
        }
        val throwaway = GroupKey(
            ByteArray(BitchatGroup.KEY_LENGTH).also(SecureRandom()::nextBytes)
        )
        val notice = signedState(record.group, throwaway) ?: return
        environment.connectedPeerID(member.fingerprint)?.let {
            environment.sendState(notice, PendingState.KEY_UPDATE, it)
        }
        environment.nostrPubkeyHex(member)?.let {
            environment.sendStateViaNostr(notice, PendingState.KEY_UPDATE, it) {}
        }
    }

    private fun send(record: GroupRecord, recipients: Map<String, PendingState>) {
        if (!isAdmin(record)) return
        val conversationID = record.group.peerID
        val payload by lazy(LazyThreadSafetyMode.NONE) { signedState(record.group, record.key) }
        val delivered = mutableSetOf<String>()
        val nowMs = environment.nowMs.coerceAtLeast(0L).toULong()
        recipients.forEach { (fingerprint, kind) ->
            val member = record.group.member(fingerprint) ?: return@forEach
            val peerID = environment.connectedPeerID(fingerprint)
            if (peerID == null) {
                environment.requestSession(fingerprint)
            } else {
                environment.sendState(payload ?: return, kind, peerID)
                delivered += fingerprint
            }
            val pubkeyHex = environment.nostrPubkeyHex(member) ?: return@forEach
            if (!environment.isNostrConnected) return@forEach
            val recipient = GroupKeyRecipient(conversationID, fingerprint)
            val attempt = GroupKeyAttempt(
                epoch = record.group.epoch.toUInt(),
                key = record.key.bytes,
                kind = kind.toCore(),
                destination = pubkeyHex
            )
            if (tracker.canBeginAttempt(recipient, attempt, nowMs) == KeyAttemptGate.Ready) {
                val signed = payload ?: return
                val generation = tracker.beginAttempt(recipient, attempt, nowMs) ?: return@forEach
                attempted += recipient
                publish(signed, recipient, kind, attempt, generation)
            }
        }
        clearPending(conversationID, delivered)
    }

    /** Sends a state the member should already have, over the mesh only. */
    private fun replay(record: GroupRecord, fingerprint: String) {
        if (!isAdmin(record) || fingerprint == environment.myFingerprint()) return
        val peerID = environment.connectedPeerID(fingerprint) ?: return
        if (!tracker.mayReplayOnReconnect(
                conversationId = record.group.peerID,
                fingerprint = fingerprint,
                nowMs = environment.nowMs.coerceAtLeast(0L).toULong()
            )
        ) {
            return
        }
        val payload = signedState(record.group, record.key) ?: return
        environment.sendState(payload, PendingState.KEY_UPDATE, peerID)
    }

    /**
     * A request is new if it is newer than the last one answered. The same request can arrive
     * over the mesh and over Nostr. Evaluated by shared Rust `GroupKeyDeliveryTracker`.
     */
    private fun mayAnswer(recipient: GroupKeyRecipient, request: GroupKeySyncRequest): Boolean =
        tracker.mayAnswerKeySync(
            conversationId = recipient.conversationId,
            senderFingerprint = recipient.fingerprint,
            requestTimestampMs = request.timestampMs.coerceAtLeast(0L).toULong(),
            nowMs = environment.nowMs.coerceAtLeast(0L).toULong()
        )

    private fun publish(
        payload: ByteArray,
        recipient: GroupKeyRecipient,
        kind: PendingState,
        attempt: GroupKeyAttempt,
        generation: ULong
    ) {
        environment.sendStateViaNostr(
            payload = payload,
            kind = kind,
            pubkeyHex = attempt.destination,
            conversationID = recipient.conversationId
        ) { accepted ->
            val outcome = tracker.completeAttempt(
                recipient = recipient,
                generation = generation,
                attempt = attempt,
                accepted = accepted,
                isStillOwed = isStillOwed(recipient, kind, attempt),
                relayConnected = environment.isNostrConnected,
                nowMs = environment.nowMs.coerceAtLeast(0L).toULong()
            )
            when (outcome) {
                KeyAttemptOutcome.ConfirmedClearPending ->
                    clearPending(recipient.conversationId, setOf(recipient.fingerprint))
                is KeyAttemptOutcome.Failed -> {
                    outcome.nextAttemptMs?.toLong()?.let(::startTimer)
                }
                KeyAttemptOutcome.StaleCleared,
                KeyAttemptOutcome.DisconnectedKeptPending,
                KeyAttemptOutcome.Ignored -> Unit
            }
        }
    }

    private fun isStillOwed(
        recipient: GroupKeyRecipient,
        kind: PendingState,
        attempt: GroupKeyAttempt
    ): Boolean {
        val record = store.record(recipient.conversationId) ?: return false
        return record.group.epoch == attempt.epoch.toLong() &&
            record.key.bytes.contentEquals(attempt.key) &&
            record.pending[recipient.fingerprint] == kind
    }

    private fun startTimer(atMs: Long) {
        if (timerAtMs <= atMs) return
        timer?.cancel()
        timerAtMs = atMs
        timer = environment.schedule((atMs - environment.nowMs).coerceAtLeast(0)) {
            timer = null
            timerAtMs = Long.MAX_VALUE
            flush()
            // What is still due after the flush could not be sent now, so let some time pass.
            tracker.nextRetryAtMs()?.toLong()?.let { nextMs ->
                val nowMs = environment.nowMs
                startTimer(if (nextMs > nowMs) nextMs else nowMs + UNSENDABLE_RETRY_MS)
            }
        }
    }

    private fun clearPending(conversationID: String, fingerprints: Set<String>) {
        if (fingerprints.isEmpty()) return
        store.clearPendingKeyDeliveries(conversationID, fingerprints)
        fingerprints.forEach { fp ->
            val recipient = GroupKeyRecipient(conversationID, fp)
            tracker.onPendingCleared(recipient)
            attempted -= recipient
        }
    }

    private fun isAdmin(record: GroupRecord): Boolean =
        environment.myFingerprint()?.let(record.group::isAdmin) == true

    private fun signedState(group: BitchatGroup, key: GroupKey): ByteArray? {
        val ownFingerprint = environment.myFingerprint() ?: return null
        return GroupStatePayload
            .makeSigned(group, key.bytes, ownFingerprint, environment::sign)
            ?.encode()
    }

    private fun PendingState.toCore(): PendingKeyDeliveryKind = when (this) {
        PendingState.INVITE -> PendingKeyDeliveryKind.INVITE
        PendingState.KEY_UPDATE -> PendingKeyDeliveryKind.KEY_UPDATE
    }

    private companion object {
        const val UNSENDABLE_RETRY_MS = 60_000L
    }
}
