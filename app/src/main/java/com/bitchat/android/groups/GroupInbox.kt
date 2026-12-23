package com.bitchat.android.groups

import com.bitchat.android.R
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.BitchatMessageType
import com.bitchat.android.model.OwnMessages
import com.bitchat.android.model.PeerNickname
import com.bitchat.android.model.ReactionHistory
import com.bitchat.android.model.RemoteMediaReference
import com.bitchat.android.service.notifications.NotificationTextUtils
import com.bitchat.core.GroupInboxBuffer as CoreGroupInboxBuffer
import java.util.Date

/**
 * Opens incoming group messages. Ones that cannot be opened yet wait briefly for an invite or a
 * new key, and the group's admins are asked for that key.
 *
 * Waiting queues, key-sync cooldowns, exponential retry schedules, and textless check-in
 * deduplication are backed by shared Rust `bitchat-core` (`GroupInboxBuffer`).
 */
internal class GroupInbox(
    private val store: GroupStore,
    private val environment: GroupEnvironment,
    private val crewRadar: CrewRadarStore,
    private val onRouteLearned: () -> Unit
) {
    private val buffer = CoreGroupInboxBuffer()
    private var retryTimer: GroupEnvironment.Cancellable? = null
    private var retryTimerAtMs = Long.MAX_VALUE

    fun onMessage(payload: ByteArray, viaNostr: Boolean) {
        val envelope = GroupMessageEnvelope.decode(payload) ?: return
        val conversationID = GroupIds.peerID(envelope.groupID)
        val record = store.record(conversationID)
        if (record == null) {
            // On the mesh everyone relays everyone's messages. Only a message addressed to us
            // can mean that an invite is on its way.
            val departedEpoch = store.departedEpoch(conversationID) ?: 0
            if (viaNostr && envelope.epoch > departedEpoch) {
                buffer.enqueueAwaitingInvite(
                    conversationId = conversationID,
                    epoch = envelope.epoch.toUInt(),
                    payload = payload,
                    nowMs = environment.nowMs.coerceAtLeast(0L).toULong()
                )
            }
            return
        }
        if (envelope.epoch < record.group.epoch) return
        if (envelope.epoch > record.group.epoch) {
            return waitForKey(conversationID, envelope.epoch, payload, record)
        }
        val plaintext = try {
            GroupCrypto.openMessage(envelope, record.key.bytes)
        } catch (_: GroupCryptoException.DecryptionFailed) {
            // Two admins rotated at once and we hold the key that lost.
            return waitForKey(conversationID, envelope.epoch, payload, record)
        } catch (_: GroupCryptoException) {
            return
        }
        deliver(plaintext, record)
    }

    /** Retries what can be opened now that a state was accepted. */
    fun onStateAccepted(conversationID: String) {
        val epoch = store.group(conversationID)?.epoch ?: return
        val plan = buffer.onStateAccepted(
            conversationId = conversationID,
            newEpoch = epoch.toUInt(),
            nowMs = environment.nowMs.coerceAtLeast(0L).toULong()
        )
        plan.readyPayloads.forEach { onMessage(it, viaNostr = false) }
        // Messages for an even newer epoch still need asking about.
        startRetryTimer(plan.nextRetryAtMs?.toLong())
    }

    /** Asks an admin who just came into range for keys we are missing. */
    fun onPeerConnected(fingerprint: String) {
        buffer.pendingEpochsForReconnect(environment.nowMs.coerceAtLeast(0L).toULong())
            .forEach { pending ->
                val record = store.record(pending.conversationId) ?: return@forEach
                if (record.group.isAdmin(fingerprint)) {
                    requestKey(record, pending.newestEpoch.toLong(), fingerprint, ignoreCooldown = true)
                }
            }
    }

    fun removeGroup(conversationID: String) {
        buffer.removeGroup(conversationID)
    }

    fun clear() {
        buffer.clear()
        retryTimer?.cancel()
        retryTimer = null
        retryTimerAtMs = Long.MAX_VALUE
    }

    private fun deliver(plaintext: GroupMessagePlaintext, record: GroupRecord) {
        val group = record.group
        // Holding the group key does not make someone the author of a message.
        val member = group.memberWithSigningKey(plaintext.senderSigningKey) ?: return
        if (member.fingerprint == environment.myFingerprint()) return
        if (environment.isBlocked(member.fingerprint)) return
        learnRoute(plaintext, member, record)

        val nowMs = environment.nowMs
        if (plaintext.timestampMs !in 0..nowMs + MAX_CLOCK_SKEW_MS) return

        val timestampMs = minOf(plaintext.timestampMs, nowMs)
        val sender = PeerNickname.clean(member.nickname)
            ?: PeerNickname.orAnonymous(plaintext.senderNickname, member.fingerprint)
        val crew = plaintext.crew
        crew?.let {
            crewRadar.record(group.peerID, member.fingerprint, sender, it, timestampMs)
        }
        val checkIn = crew?.checkIn
        val withinNotifyWindow = nowMs - timestampMs <= NOTIFICATION_WINDOW_MS
        val withinCheckInLifetime = nowMs - timestampMs < CrewRadarStore.CHECK_IN_TTL_MS
        // A Crew Mode pin alone has no text and only updates the radar. A textless check-in still
        // alerts the crew while it is live on the radar so a minimal sender cannot drop a notice.
        if (plaintext.content.isBlank()) {
            if (checkIn != null &&
                withinCheckInLifetime &&
                buffer.recordTextlessCheckIn(group.peerID, plaintext.messageID) &&
                !environment.isViewing(group.peerID)
            ) {
                environment.notifyCrewCheckIn(
                    conversationID = group.peerID,
                    groupName = group.name,
                    senderNickname = sender,
                    checkIn = checkIn,
                    hasLocation = crew.location != null
                )
            }
            return
        }
        // Voice notes arrive as a reference to a file, whose text holds its key and is never shown.
        val type = RemoteMediaReference.messageTypeOf(plaintext.content)
        val message = BitchatMessage(
            id = plaintext.messageID,
            sender = sender,
            content = plaintext.content,
            type = type,
            timestamp = Date(timestampMs),
            isPrivate = true,
            recipientNickname = group.name,
            senderPeerID = member.fingerprint.take(16),
            // A reference keeps its shared ID once the content becomes a local path.
            wireMessageID = plaintext.messageID.takeIf { type != BitchatMessageType.Message }
        )
        val isNew = environment.absorbLiveVoice(group.peerID, message) ||
            environment.appendMessage(group.peerID, message)
        if (isNew && !environment.isViewing(group.peerID) && withinNotifyWindow) {
            if (checkIn != null && withinCheckInLifetime) {
                environment.notifyCrewCheckIn(
                    conversationID = group.peerID,
                    groupName = group.name,
                    senderNickname = sender,
                    checkIn = checkIn,
                    hasLocation = crew.location != null
                )
            } else {
                val text = notificationText(message, group.peerID) ?: return
                environment.notify(
                    group.peerID,
                    environment.text(R.string.group_notification_title, sender, group.name),
                    text
                )
            }
        }
    }

    /** What a notification says about [message], or null for a reaction taken back. */
    private fun notificationText(message: BitchatMessage, conversationID: String): String? {
        // Anyone in a group can share a nickname, so own messages are known by peer ID only.
        val isOwn = OwnMessages.matcher(environment.myPeerID, nickname = null)
        val conversation = environment.conversation(conversationID)
        if (ReactionHistory.isRemoval(message, conversation, isOwn, isGroup = true)) return null
        return NotificationTextUtils.buildPrivateMessagePreview(message)
    }

    private fun learnRoute(
        plaintext: GroupMessagePlaintext,
        member: GroupMember,
        record: GroupRecord
    ) {
        val pubkeyHex = plaintext.senderNostrPubkeyHex ?: return
        val belongsToSomeoneElse = record.group.members.any {
            it.fingerprint != member.fingerprint &&
                environment.favoriteNostrPubkeyHex(it.fingerprint) == pubkeyHex
        }
        if (belongsToSomeoneElse) return
        if (store.recordVerifiedRoute(record.group.peerID, member, pubkeyHex)) onRouteLearned()
    }

    private fun waitForKey(
        conversationID: String,
        epoch: Long,
        payload: ByteArray,
        record: GroupRecord
    ) {
        val nextRetryAt = buffer.enqueueAwaitingKey(
            conversationId = conversationID,
            epoch = epoch.toUInt(),
            payload = payload,
            nowMs = environment.nowMs.coerceAtLeast(0L).toULong()
        )
        askAdmins(record, epoch)
        startRetryTimer(nextRetryAt?.toLong())
    }

    private fun askAdmins(record: GroupRecord, observedEpoch: Long) {
        val ownFingerprint = environment.myFingerprint()
        record.group.allAdmins.filter { it != ownFingerprint }.forEach { admin ->
            requestKey(record, observedEpoch, admin, ignoreCooldown = false)
        }
    }

    private fun retryKeyRequests() {
        val retries = buffer.popDueKeyRetries(environment.nowMs.coerceAtLeast(0L).toULong())
        retries.due.forEach { pending ->
            val record = store.record(pending.conversationId)
            if (record == null) {
                buffer.removeGroup(pending.conversationId)
                return@forEach
            }
            askAdmins(record, pending.newestEpoch.toLong())
        }
        startRetryTimer(buffer.nextRetryAtMs()?.toLong())
    }

    private fun startRetryTimer(atMs: Long?) {
        if (atMs == null) return
        if (retryTimer != null && retryTimerAtMs <= atMs) return
        retryTimer?.cancel()
        retryTimerAtMs = atMs
        retryTimer = environment.schedule((atMs - environment.nowMs).coerceAtLeast(0)) {
            retryTimer = null
            retryTimerAtMs = Long.MAX_VALUE
            retryKeyRequests()
        }
    }

    private fun requestKey(
        record: GroupRecord,
        observedEpoch: Long,
        admin: String,
        ignoreCooldown: Boolean
    ) {
        val group = record.group
        val ownFingerprint = environment.myFingerprint() ?: return
        if (environment.isBlocked(admin)) return
        val nowMs = environment.nowMs
        if (!buffer.canRequestKeySync(
                conversationId = group.peerID,
                adminFingerprint = admin,
                nowMs = nowMs.coerceAtLeast(0L).toULong(),
                ignoreCooldown = ignoreCooldown
            )
        ) {
            return
        }

        val peerID = environment.connectedPeerID(admin)
        // Once a session is up, onPeerConnected asks again.
        if (peerID == null) environment.requestSession(admin)
        val pubkeyHex = group.member(admin)
            ?.let(environment::nostrPubkeyHex)
            ?.takeIf { environment.isNostrConnected }
        if (peerID == null && pubkeyHex == null) return

        val request = GroupKeySyncRequest.makeSigned(
            group.groupID, group.epoch, observedEpoch, ownFingerprint, nowMs, environment::sign
        )?.encode() ?: return
        buffer.markKeySyncRequested(group.peerID, admin, nowMs.coerceAtLeast(0L).toULong())
        peerID?.let { environment.sendState(request, PendingState.KEY_UPDATE, it) }
        pubkeyHex?.let {
            environment.sendStateViaNostr(request, PendingState.KEY_UPDATE, it, group.peerID) {}
        }
    }

    companion object {
        const val MAX_WAITING = 32
        private const val MAX_CLOCK_SKEW_MS = 120_000L
        private const val NOTIFICATION_WINDOW_MS = 24 * 60 * 60 * 1000L
    }
}
