package com.bitchat.android.groups

import com.bitchat.android.features.voice.LiveVoiceManager
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.BitchatMessageType
import com.bitchat.android.model.PeerNickname
import com.bitchat.android.model.ReactionHistory
import com.bitchat.android.model.RemoteMediaReference
import com.bitchat.android.model.mediaFileName
import com.bitchat.android.model.remoteMedia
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
class GroupInbox(
    private val store: GroupStore,
    private val environment: GroupEnvironment,
    private val crewRadar: CrewRadarStore,
    private val onRouteLearned: () -> Unit
) {
    private val buffer = CoreGroupInboxBuffer()
    /**
     * Tracks queued payloads that arrived via Nostr so [onStateAccepted] replays them with
     * `viaNostr = true` (`bitchat-core`'s `GroupInboxBuffer` does not yet carry `via_nostr`).
     */
    private val queuedViaNostrByGroup = mutableMapOf<String, LinkedHashSet<SealedPayload>>()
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
                if (buffer.enqueueAwaitingInvite(
                        conversationId = conversationID,
                        epoch = envelope.epoch.toUInt(),
                        payload = payload,
                        nowMs = environment.nowMs.coerceAtLeast(0L).toULong()
                    )
                ) {
                    recordQueuedViaNostr(conversationID, payload)
                }
            }
            return
        }
        if (envelope.epoch < record.group.epoch) return
        if (envelope.epoch > record.group.epoch) {
            return waitForKey(conversationID, envelope.epoch, payload, record, viaNostr)
        }
        val plaintext = try {
            GroupCrypto.openMessage(envelope, record.key.bytes)
        } catch (_: GroupCryptoException.DecryptionFailed) {
            // Two admins rotated at once and we hold the key that lost.
            return waitForKey(conversationID, envelope.epoch, payload, record, viaNostr)
        } catch (_: GroupCryptoException) {
            return
        }
        deliver(plaintext, record, viaNostr)
    }

    /** Retries what can be opened now that a state was accepted. */
    fun onStateAccepted(conversationID: String) {
        val epoch = store.group(conversationID)?.epoch ?: return
        val plan = buffer.onStateAccepted(
            conversationId = conversationID,
            newEpoch = epoch.toUInt(),
            nowMs = environment.nowMs.coerceAtLeast(0L).toULong()
        )
        val nostrPayloads = queuedViaNostrByGroup[conversationID]
        plan.readyPayloads.forEach { queuedPayload ->
            val wasViaNostr = nostrPayloads?.remove(SealedPayload(queuedPayload)) == true
            onMessage(queuedPayload, viaNostr = wasViaNostr)
        }
        if (nostrPayloads != null && nostrPayloads.isEmpty()) {
            queuedViaNostrByGroup.remove(conversationID)
        }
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
        queuedViaNostrByGroup.remove(conversationID)
    }

    fun clear() {
        buffer.clear()
        queuedViaNostrByGroup.clear()
        retryTimer?.cancel()
        retryTimer = null
        retryTimerAtMs = Long.MAX_VALUE
    }

    private fun deliver(plaintext: GroupMessagePlaintext, record: GroupRecord, viaNostr: Boolean) {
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
        val isLatestCheckIn = crew != null &&
            crewRadar.record(group.peerID, member.fingerprint, sender, crew, timestampMs)
        // One that expired or was overtaken by a newer one says nothing about the member any more.
        val checkIn = crew?.checkIn?.takeIf { isLatestCheckIn }
        val notifyCheckIn = { latest: CrewCheckInPayload ->
            environment.notifyCrewCheckIn(
                conversationID = group.peerID,
                groupName = group.name,
                senderNickname = sender,
                senderFingerprint = member.fingerprint,
                checkIn = latest,
                hasLocation = crew?.location != null
            )
        }
        val withinNotifyWindow = nowMs - timestampMs <= NOTIFICATION_WINDOW_MS
        // A Crew Mode pin alone has no text and only updates the radar. A textless check-in still
        // alerts the crew while it is live on the radar so a minimal sender cannot drop a notice.
        if (plaintext.content.isBlank()) {
            if (checkIn != null && buffer.recordTextlessCheckIn(group.peerID, plaintext.messageID)) {
                notifyCheckIn(checkIn)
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
            senderPeerID = member.fingerprint.take(BitchatGroup.SENDER_ID_LENGTH),
            // A reference keeps its shared ID once the content becomes a local path.
            wireMessageID = plaintext.messageID.takeIf { type != BitchatMessageType.Message }
        )
        val isFreshWalkieVoice = type == BitchatMessageType.Audio &&
            message.remoteMedia != null &&
            (nowMs - timestampMs) <= WALKIE_LIVE_MAX_AGE_MS &&
            when {
                plaintext.walkiePtt != null ->
                    plaintext.walkiePtt.isAutoplayPtt &&
                        plaintext.walkiePtt.durationMs <= WALKIE_MAX_AUTOPLAY_DURATION_MS
                plaintext.hasWalkiePttExtension -> false
                else -> LiveVoiceManager.burstIDFromVoiceFileName(message.mediaFileName) != null
            }
        val triggerInternetWalkie: ((BitchatMessage) -> Unit)? = if (isFreshWalkieVoice) {
            { targetMessage ->
                environment.onInternetWalkieVoice(
                    conversationID = group.peerID,
                    groupName = group.name,
                    message = targetMessage,
                    walkiePtt = plaintext.walkiePtt,
                    viaNostr = viaNostr,
                    isUnsolicitedGroup = record.isUnsolicited,
                    senderFingerprint = member.fingerprint
                )
            }
        } else {
            null
        }
        val absorbed = environment.absorbLiveVoice(
            group.peerID,
            message,
            onIncompleteRecovery = triggerInternetWalkie
        )
        val appended = !absorbed && environment.appendMessage(group.peerID, message)
        val isNew = absorbed || appended
        if (!absorbed && appended && triggerInternetWalkie != null) {
            triggerInternetWalkie(message)
        }
        if (!isNew) return
        if (checkIn != null) {
            notifyCheckIn(checkIn)
        } else if (!environment.isViewing(group.peerID) && withinNotifyWindow) {
            val text = notificationText(message, group.peerID) ?: return
            environment.notify(
                group.peerID,
                environment.text(GroupText.NOTIFICATION_TITLE, sender, group.name),
                text
            )
        }
    }

    /** What a notification says about [message], or null for a reaction taken back. */
    private fun notificationText(message: BitchatMessage, conversationID: String): String? {
        val conversation = environment.conversation(conversationID)
        val isOwn = { it: BitchatMessage -> it.isFromSelf(environment.myPeerID) }
        if (ReactionHistory.isRemoval(message, conversation, isOwn, isGroup = true)) return null
        return NotificationTextUtils.buildPrivateMessagePreview(message, environment.previewLabels)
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
        record: GroupRecord,
        viaNostr: Boolean
    ) {
        val nextRetryAt = buffer.enqueueAwaitingKey(
            conversationId = conversationID,
            epoch = epoch.toUInt(),
            payload = payload,
            nowMs = environment.nowMs.coerceAtLeast(0L).toULong()
        )
        if (viaNostr) {
            recordQueuedViaNostr(conversationID, payload)
        }
        askAdmins(record, epoch)
        startRetryTimer(nextRetryAt?.toLong())
    }

    private fun recordQueuedViaNostr(conversationID: String, payload: ByteArray) {
        val set = queuedViaNostrByGroup.getOrPut(conversationID) { LinkedHashSet() }
        set.add(SealedPayload(payload))
        while (set.size > MAX_QUEUED_VIA_NOSTR_PER_GROUP) {
            val iterator = set.iterator()
            if (iterator.hasNext()) {
                iterator.next()
                iterator.remove()
            } else {
                break
            }
        }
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
        private const val MAX_CLOCK_SKEW_MS = 120_000L
        private const val NOTIFICATION_WINDOW_MS = 24 * 60 * 60 * 1000L
        internal const val WALKIE_LIVE_MAX_AGE_MS = 45_000L
        internal const val WALKIE_MAX_AUTOPLAY_DURATION_MS = 65_000L
        private const val MAX_QUEUED_VIA_NOSTR_PER_GROUP = 64
    }
}
