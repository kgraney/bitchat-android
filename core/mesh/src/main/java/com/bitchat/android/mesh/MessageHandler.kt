package com.bitchat.android.mesh

import android.util.Log
import com.bitchat.android.favorites.FavoriteControlMessage
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.BitchatMessageType
import com.bitchat.android.model.AuthenticatedPeerState
import com.bitchat.android.model.PeerNickname
import com.bitchat.android.model.RoutedPacket
import com.bitchat.android.protocol.BinaryProtocol
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.services.meshgraph.RoutePlanner
import com.bitchat.android.sync.PacketIdUtil
import com.bitchat.android.util.toHexString
import com.bitchat.android.features.voice.LiveVoiceManager
import com.bitchat.android.features.voice.LiveVoiceScope
import com.bitchat.android.features.voice.VoiceBurstPacket
import com.bitchat.core.AnnounceTrustDecision
import com.bitchat.core.EarlyCiphertextBuffer
import com.bitchat.core.IncomingFileValidationResult
import com.bitchat.core.NoiseDecryptFailureAction
import com.bitchat.core.cryptoClassifyNoiseDecryptFailure
import com.bitchat.core.liveVoicePublicFrameFresh
import com.bitchat.core.protocolEvaluateAnnounceTrust
import com.bitchat.core.protocolIsFileTransferSelfEcho
import com.bitchat.core.protocolPlanIncomingFileDelivery
import com.bitchat.core.protocolValidateAnnouncementTimestamp
import kotlinx.coroutines.*
import java.util.*

sealed class AnnounceHandlingResult {
    data class Accepted(val isFirst: Boolean) : AnnounceHandlingResult()
    object HistoricalAccepted : AnnounceHandlingResult()
    object Rejected : AnnounceHandlingResult()
}

/**
 * Handles processing of different message types
 * Extracted from BluetoothMeshService for better separation of concerns
 */
class MessageHandler(private val myPeerID: String, private val appContext: android.content.Context) {
    
    companion object {
        private const val TAG = "MessageHandler"
    }

    // Delegate for callbacks
    var delegate: MessageHandlerDelegate? = null

    // Reference to PacketProcessor for recursive packet handling
    var packetProcessor: PacketProcessor? = null

    // Injectable wall clock for deterministic freshness tests
    var clockMs: () -> Long = { System.currentTimeMillis() }

    // Coroutines
    private val handlerScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    // Bounded early-ciphertext buffer from bitchat-core (4/peer, 32 global, 10 s TTL) for
    // Noise transport frames that race slightly ahead of responder Message 3 completion.
    private val earlyCiphertextBuffer = EarlyCiphertextBuffer()

    /**
     * Handle Noise encrypted transport message - SIMPLIFIED iOS-compatible version
     * Uses NoisePayloadType system exactly like iOS SimplifiedBluetoothService
     *
     * Returns false when the payload could not be decrypted, so callers can treat the
     * packet as not liveness-proving (no lastSeen refresh, no relay).
     */
    suspend fun handleNoiseEncrypted(
        routed: RoutedPacket,
        isDeferredRetry: Boolean = false
    ): Boolean {
        val packet = routed.packet
        val peerID = routed.peerID ?: "unknown"

        // Skip our own messages
        if (peerID == myPeerID) return true

        // Check if this message is for us
        val recipientID = packet.recipientID?.toHexString()
        if (recipientID != myPeerID) {
            return true
        }

        // Enforce per-peer and global sliding-window Noise message rate limit before AEAD decrypt.
        if (!isDeferredRetry && delegate?.isNoiseMessageRateLimited(peerID) == true) {
            Log.w(TAG, "Rate-limited NOISE_ENCRYPTED message from ${peerID.take(8)}")
            return false
        }

        try {
            // Decrypt the message using the Noise service (typed failure when available, falling back
            // to decryptFromPeer for minimal test delegates).
            val typedOutcome = delegate?.decryptFromPeerOrFailure(packet.payload, peerID)
            val (decryption, errorKind) = if (typedOutcome != null) {
                typedOutcome
            } else {
                val legacy = delegate?.decryptFromPeer(packet.payload, peerID)
                if (legacy != null) {
                    legacy to null
                } else {
                    val fallbackErr = if (delegate?.hasNoiseSession(peerID) == true) {
                        "DecryptionFailed"
                    } else {
                        "SessionNotFound"
                    }
                    null to fallbackErr
                }
            }
            if (decryption == null) {
                Log.w(TAG, "Failed to decrypt Noise message from $peerID ($errorKind)")
                registerDecryptFailure(peerID, packet, errorKind ?: "DecryptionFailed", isDeferredRetry)
                return false
            }
            // Proof that the peer reaches us, so routes to it are not failing
            RoutePlanner.noteInboundActivity(peerID)
            val decryptedData = decryption.plaintext

            if (decryptedData.isEmpty()) {
                Log.w(TAG, "Decrypted data is empty from $peerID")
                return true
            }

            val noisePayload = com.bitchat.android.model.NoisePayload.decode(decryptedData)
            if (noisePayload == null) {
                Log.w(TAG, "Failed to parse NoisePayload from $peerID")
                return true
            }
            
            if (isRefusedFromBlockedPeer(noisePayload) &&
                delegate?.isPeerBlocked(peerID, decryption.authenticatedSession.remoteStaticKey) == true
            ) {
                // No storage, notification or delivery ACK: the sender must not learn it arrived.
                Log.d(TAG, "Ignoring ${noisePayload.type} from a blocked peer")
                return true
            }

            when (noisePayload.type) {
                com.bitchat.android.model.NoisePayloadType.PRIVATE_MESSAGE -> {
                    // Decode TLV private message exactly like iOS
                    val privateMessage = com.bitchat.android.model.PrivateMessagePacket.decode(noisePayload.data)
                    if (privateMessage != null) {
                        // Handle favorite/unfavorite notifications embedded as PMs
                        val pmContent = privateMessage.content
                        if (FavoriteControlMessage.parse(pmContent) != null) {
                            handleFavoriteNotificationFromMesh(
                                content = pmContent,
                                fromPeerID = peerID,
                                authenticatedRemoteStaticKey = decryption.authenticatedSession.remoteStaticKey
                            )
                            // Acknowledge delivery for UX parity
                            sendDeliveryAck(privateMessage.messageID, peerID)
                            return true
                        }
                        
                        // Create BitchatMessage - preserve source packet timestamp
                        val type = com.bitchat.android.model.RemoteMediaReference
                            .messageTypeOf(privateMessage.content)
                        val message = BitchatMessage(
                            id = privateMessage.messageID,
                            sender = delegate?.getPeerNickname(peerID) ?: "Unknown",
                            content = privateMessage.content,
                            type = type,
                            timestamp = java.util.Date(packet.timestamp.toLong()),
                            isRelay = false,
                            originalSender = null,
                            isPrivate = true,
                            recipientNickname = delegate?.getMyNickname(),
                            senderPeerID = peerID,
                            mentions = null,
                            // A reference keeps its shared ID once the content becomes a local path.
                            wireMessageID = privateMessage.messageID
                                .takeIf { type != com.bitchat.android.model.BitchatMessageType.Message }
                        )
                        
                        // Notify delegate
                        delegate?.onMessageReceived(message)
                        
                        // Send delivery ACK exactly like iOS
                        sendDeliveryAck(privateMessage.messageID, peerID)
                    }
                }
                
                com.bitchat.android.model.NoisePayloadType.FILE_TRANSFER -> {
                    // Handle encrypted file transfer. Photos and voice notes get the ID the sender
                    // derives too (as on iOS); anything else a unique one.
                    val file = com.bitchat.android.model.BitchatFilePacket.decode(noisePayload.data)
                    if (file != null) {
                        val validation = com.bitchat.android.features.file.FileUtils.validateIncomingFile(file)
                        if (validation !is IncomingFileValidationResult.Accepted) {
                            Log.w(TAG, "Dropping invalid encrypted file transfer from ${peerID.take(8)}: $validation")
                            return true
                        }
                        Log.d(TAG, "Encrypted file from $peerID: ${file.fileSize} bytes")
                        val sharedId = privateMediaMessageID(
                            wireMode = PrivateMediaWireMode.ENCRYPTED_NOISE_0X20,
                            senderPeerID = peerID,
                            recipientPeerID = myPeerID,
                            fileName = file.fileName
                        )
                        if (sharedId != null && delegate?.hasMessage(sharedId) == true) {
                            // A resend of something already here: confirm it again, keep one copy.
                            sendDeliveryAck(sharedId, peerID)
                            return true
                        }
                        val uniqueMsgId = sharedId ?: java.util.UUID.randomUUID().toString().uppercase()
                        val savedPath = com.bitchat.android.features.file.FileUtils.saveIncomingFile(appContext, file)
                        val message = BitchatMessage(
                            id = uniqueMsgId,
                            sender = delegate?.getPeerNickname(peerID) ?: "Unknown",
                            content = savedPath,
                            type = com.bitchat.android.features.file.FileUtils.messageTypeForMime(file.mimeType),
                            timestamp = java.util.Date(packet.timestamp.toLong()),
                            isRelay = false,
                            isPrivate = true,
                            recipientNickname = delegate?.getMyNickname(),
                            senderPeerID = peerID
                        )

                        if (!LiveVoiceManager.getInstance(appContext).absorbFinalizedVoiceNote(message) &&
                            LiveVideoIngress.sink?.absorbFinalizedVideo(message) != true
                        ) {
                            delegate?.onMessageReceived(message)
                        }

                        // Send delivery ACK with generated message ID
                        sendDeliveryAck(uniqueMsgId, peerID)
                    } else {
                        Log.w(TAG, "Failed to decode encrypted file transfer from $peerID")
                    }
                }

                com.bitchat.android.model.NoisePayloadType.VOICE_FRAME -> {
                    return handlePrivateVoiceFrame(
                        peerID = peerID,
                        remoteStaticKey = decryption.authenticatedSession.remoteStaticKey,
                        payload = noisePayload.data,
                        timestampMs = packet.timestamp.toLong()
                    )
                }

                com.bitchat.android.model.NoisePayloadType.VIDEO_FRAME -> {
                    // Without a registered player (Wear OS) the frame is accepted and dropped.
                    return LiveVideoIngress.sink?.handleFrame(
                        peerID = peerID,
                        nickname = delegate?.getPeerNickname(peerID) ?: peerID,
                        isPrivate = true,
                        payload = noisePayload.data,
                        timestampMs = packet.timestamp.toLong()
                    ) ?: true
                }

                com.bitchat.android.model.NoisePayloadType.PEER_STATE -> {
                    val authenticatedState = AuthenticatedPeerState.decode(noisePayload.data)
                    if (authenticatedState == null) {
                        Log.w(TAG, "Dropping malformed authenticated peer state from ${peerID.take(8)}")
                    } else {
                        delegate?.onAuthenticatedPeerStateReceived(
                            peerID,
                            authenticatedState,
                            decryption.authenticatedSession
                        )
                    }
                }

                com.bitchat.android.model.NoisePayloadType.NOSTR_ROUTE_EXCHANGE -> {
                    val noiseKey = decryption.authenticatedSession.remoteStaticKey
                        .takeIf { it.size == 32 }
                        ?: delegate?.getPeerInfo(peerID)?.noisePublicKey
                    if (noiseKey != null && noiseKey.size == 32) {
                        val payloadText = String(noisePayload.data, Charsets.UTF_8)
                        val parsed = FavoriteControlMessage.parse(payloadText)
                        val existingOwner = parsed?.npub?.let {
                            com.bitchat.android.favorites.FavoritesPersistenceService.shared.findNoiseKey(it)
                        }
                        val hasConsent = com.bitchat.android.favorites.FavoritesPersistenceService.shared
                            .getFavoriteStatus(noiseKey) != null
                        val localNoiseKey = delegate?.getLocalNoisePublicKey()
                            ?.takeIf { it.size == 32 }
                            ?: ByteArray(32)
                        val blocked = delegate?.isPeerBlocked(peerID, noiseKey) == true ||
                            (parsed?.npub != null && delegate?.isPeerBlocked(parsed.npub, null) == true)
                        val admission = com.bitchat.core.nostrEvaluateRouteExchangeInbound(
                            payloadUtf8 = payloadText,
                            senderNoisePublicKey = noiseKey,
                            localNoisePublicKey = localNoiseKey,
                            allowNostrRouteExchange = true,
                            hasLocalConsent = hasConsent,
                            isSenderOrNostrBlocked = blocked,
                            existingNpubOwnerNoiseKey = existingOwner
                        )
                        if (admission is com.bitchat.core.NostrRouteExchangeAdmissionFfi.Admit) {
                            com.bitchat.android.favorites.FavoritesPersistenceService.shared
                                .updateNostrPublicKey(noiseKey, admission.nostrNpub)
                            com.bitchat.android.favorites.FavoritesPersistenceService.shared
                                .updateNostrPublicKeyForPeerID(peerID, admission.nostrNpub)
                        }
                    }
                }
                
                com.bitchat.android.model.NoisePayloadType.DELIVERED -> {
                    // Handle delivery ACK exactly like iOS
                    val messageID = String(noisePayload.data, Charsets.UTF_8)
                    Log.d(TAG, "Delivery ACK from $peerID for $messageID")
                    
                    // Simplified: Call delegate with messageID and peerID directly
                    delegate?.onDeliveryAckReceived(messageID, peerID)
                }
                
                com.bitchat.android.model.NoisePayloadType.READ_RECEIPT -> {
                    // Handle read receipt exactly like iOS
                    val messageID = String(noisePayload.data, Charsets.UTF_8)
                    Log.d(TAG, "Read receipt from $peerID for $messageID")
                    
                    // Simplified: Call delegate with messageID and peerID directly
                    delegate?.onReadReceiptReceived(messageID, peerID)
                }
                com.bitchat.android.model.NoisePayloadType.VERIFY_CHALLENGE -> {
                    delegate?.onVerifyChallengeReceived(peerID, noisePayload.data, packet.timestamp.toLong())
                }
                com.bitchat.android.model.NoisePayloadType.VERIFY_RESPONSE -> {
                    delegate?.onVerifyResponseReceived(peerID, noisePayload.data, packet.timestamp.toLong())
                }
                com.bitchat.android.model.NoisePayloadType.GROUP_INVITE -> {
                    delegate?.onGroupInviteReceived(
                        peerID,
                        decryption.authenticatedSession.remoteStaticKey.copyOf(),
                        noisePayload.data
                    )
                }
                com.bitchat.android.model.NoisePayloadType.GROUP_KEY_UPDATE -> {
                    delegate?.onGroupKeyUpdateReceived(
                        peerID,
                        decryption.authenticatedSession.remoteStaticKey.copyOf(),
                        noisePayload.data
                    )
                }
            }
            
        } catch (e: Exception) {
            Log.e(TAG, "Error processing Noise encrypted message from $peerID: ${e.message}")
        }
        return true
    }

    /**
     * What a blocked peer may not send us. Groups check their own members, and receipts and session
     * state say nothing to the user. A direct voice frame counts, one for a group does not.
     */
    private fun isRefusedFromBlockedPeer(payload: com.bitchat.android.model.NoisePayload): Boolean =
        when (payload.type) {
            com.bitchat.android.model.NoisePayloadType.PRIVATE_MESSAGE,
            com.bitchat.android.model.NoisePayloadType.FILE_TRANSFER,
            com.bitchat.android.model.NoisePayloadType.NOSTR_ROUTE_EXCHANGE -> true
            com.bitchat.android.model.NoisePayloadType.VOICE_FRAME ->
                VoiceBurstPacket.decode(payload.data)?.groupID == null
            else -> false
        }

    /**
     * Handle a decrypt failure from a verified peer using shared `bitchat-core` policy
     * (`cryptoClassifyNoiseDecryptFailure`, formally proven in Kani):
     * - Forged, corrupted, or replayed ciphertexts against an established session are strictly
     *   `DropOnly` (eliminating unauthenticated session-teardown DoS).
     * - Early ciphertexts arriving while a responder handshake is awaiting Message 3 are buffered
     *   in [earlyCiphertextBuffer] and replayed when [drainDeferredCiphertexts] runs.
     * - Missing sessions for verified peers initiate a handshake; expired/exhausted sessions reset
     *   and re-handshake.
     */
    private fun registerDecryptFailure(
        peerID: String,
        packet: BitchatPacket,
        errorKind: String,
        isDeferredRetry: Boolean
    ) {
        if (peerID == "unknown" || peerID == myPeerID) return
        val peerInfo = delegate?.getPeerInfo(peerID)
        if (peerInfo == null || !peerInfo.isVerifiedNickname) return
        val signature = packet.signature
        if (signature != null) {
            val signingPublicKey = peerInfo.signingPublicKey ?: return
            val signingPreimages = BinaryProtocol.signingPreimagesForVerification(packet)
            if (signingPreimages.isEmpty() || signingPreimages.none { preimage ->
                    delegate?.verifyEd25519Signature(signature, preimage, signingPublicKey) == true
                }
            ) {
                Log.w(TAG, "Ignoring decrypt failure from $peerID with invalid packet signature")
                return
            }
        }
        if (packet.ttl < com.bitchat.android.util.AppConstants.MESSAGE_TTL_HOPS &&
            delegate?.hasOtherTransportNoiseSession(peerID) == true
        ) {
            return
        }
        val awaitingResponder = delegate?.isAwaitingResponderHandshakeCompletion(peerID) == true
        val hasAnySession =
            (delegate?.hasAnyNoiseSession(peerID) == true) || (delegate?.hasNoiseSession(peerID) == true)
        when (
            cryptoClassifyNoiseDecryptFailure(
                errorKind = errorKind,
                awaitingResponderCompletion = awaitingResponder,
                isDeferredRetry = isDeferredRetry,
                hasAnySession = hasAnySession
            )
        ) {
            NoiseDecryptFailureAction.DROP_ONLY -> Unit
            NoiseDecryptFailureAction.DEFER_EARLY_CIPHERTEXT -> {
                val nowMs = clockMs().coerceAtLeast(0L).toULong()
                earlyCiphertextBuffer.defer(
                    peerId = peerID,
                    packetTimestampMs = packet.timestamp,
                    payload = packet.payload,
                    nowMs = nowMs
                )
            }
            NoiseDecryptFailureAction.INITIATE_HANDSHAKE -> {
                try {
                    delegate?.initiateNoiseHandshake(peerID)
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to initiate handshake with $peerID: ${e.message}")
                }
            }
            NoiseDecryptFailureAction.CLEAR_SESSION_AND_REHANDSHAKE -> {
                Log.w(TAG, "Noise session with $peerID expired/exhausted ($errorKind); resetting and re-handshaking")
                try {
                    delegate?.removeNoiseSession(peerID)
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to reset Noise session for $peerID: ${e.message}")
                }
                try {
                    delegate?.initiateNoiseHandshake(peerID)
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to re-initiate handshake with $peerID: ${e.message}")
                }
            }
        }
    }

    /**
     * Drains and replays early ciphertexts buffered for [peerID] once its Noise handshake completes.
     */
    suspend fun drainDeferredCiphertexts(peerID: String) {
        val nowMs = clockMs().coerceAtLeast(0L).toULong()
        val deferred = earlyCiphertextBuffer.drainForPeer(peerID, nowMs)
        if (deferred.isEmpty()) return
        val senderBytes = hexStringToByteArray(peerID)
        val recipientBytes = hexStringToByteArray(myPeerID)
        for (item in deferred) {
            val packet = BitchatPacket(
                version = 1u,
                type = MessageType.NOISE_ENCRYPTED.value,
                senderID = senderBytes,
                recipientID = recipientBytes,
                timestamp = item.packetTimestampMs,
                payload = item.payload,
                signature = null,
                ttl = com.bitchat.android.util.AppConstants.MESSAGE_TTL_HOPS
            )
            handleNoiseEncrypted(RoutedPacket(packet, peerID), isDeferredRetry = true)
        }
    }

    /** Clears any buffered early ciphertexts when [peerID] disconnects or resets. */
    fun clearDeferredCiphertexts(peerID: String) {
        earlyCiphertextBuffer.clearPeer(peerID)
    }

    /** Returns false for packets that must be neither stored, relayed nor counted as liveness. */
    fun handleGroupMessage(
        routed: RoutedPacket,
        nowMs: Long = System.currentTimeMillis()
    ): Boolean {
        val packet = routed.packet
        if (!GroupMessagePacketPolicy.isAcceptable(packet, nowMs)) return false
        delegate?.onGroupMessageReceived(packet.payload, packet.timestamp.toLong())
        return true
    }
    
    /**
     * Send delivery ACK for a received private message - exactly like iOS
     */
    private suspend fun sendDeliveryAck(messageID: String, senderPeerID: String) {
        try {
            // Create ACK payload: [type byte] + [message ID] - exactly like iOS
            val ackPayload = com.bitchat.android.model.NoisePayload(
                type = com.bitchat.android.model.NoisePayloadType.DELIVERED,
                data = messageID.toByteArray(Charsets.UTF_8)
            )
            
            // Encrypt the payload
            val encryptedPayload = delegate?.encryptForPeer(ackPayload.encode(), senderPeerID)
            if (encryptedPayload == null) {
                Log.w(TAG, "Failed to encrypt delivery ACK for $senderPeerID")
                return
            }
            
            // Create NOISE_ENCRYPTED packet exactly like iOS
                val packet = BitchatPacket(
                    version = 1u,
                    type = MessageType.NOISE_ENCRYPTED.value,
                    senderID = hexStringToByteArray(myPeerID),
                    recipientID = hexStringToByteArray(senderPeerID),
                    timestamp = System.currentTimeMillis().toULong(),
                    payload = encryptedPayload,
                    signature = null,
                    ttl = com.bitchat.android.util.AppConstants.MESSAGE_TTL_HOPS // Same TTL as iOS messageTTL
                )
            
            delegate?.sendPacket(packet)
            
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send delivery ACK to $senderPeerID: ${e.message}")
        }
    }
    
    /**
     * Handle announce message with TLV decoding and signature verification - exactly like iOS
     */
    suspend fun handleAnnounce(routed: RoutedPacket): Boolean {
        return (handleAnnounceWithResult(routed) as? AnnounceHandlingResult.Accepted)?.isFirst ?: false
    }

    suspend fun handleAnnounceWithResult(routed: RoutedPacket): AnnounceHandlingResult {
        val packet = routed.packet
        val peerID = routed.peerID ?: "unknown"

        if (peerID == myPeerID) return AnnounceHandlingResult.Rejected

        // Peers use wall-clock packet timestamps; tolerate moderate device clock skew
        // during identity learning, or later signed messages cannot be verified.
        // Local sync responses (TTL = 0) may also carry historical key-bearing announcements
        // older than STALE_PEER_TIMEOUT_MS (up to 6 hours) so departed senders' public messages
        // can be verified without marking those peers online.
        if (packet.timestamp > Long.MAX_VALUE.toULong()) {
            return AnnounceHandlingResult.Rejected
        }
        val now = clockMs()
        val packetTs = packet.timestamp.toLong()
        val nowU = now.coerceAtLeast(0L).toULong()
        val isSyncPacket = packet.ttl == com.bitchat.android.util.AppConstants.SYNC_TTL_HOPS
        if (!protocolValidateAnnouncementTimestamp(packet.timestamp, nowU, allowHistorical = isSyncPacket)) {
            Log.w(TAG, "Ignoring ANNOUNCE from ${peerID.take(8)} outside allowed timestamp window")
            return AnnounceHandlingResult.Rejected
        }
        val isHistoricalSyncAnnounce = isSyncPacket &&
            nowU >= packet.timestamp &&
            (nowU - packet.timestamp) > com.bitchat.android.util.AppConstants.Mesh.STALE_PEER_TIMEOUT_MS.toULong()
        
        val cached = packet.cachedVerifiedAnnouncement
        val announcement = if (
            cached != null &&
            cached.peerID == peerID &&
            cached.payloadRef === packet.payload &&
            cached.signatureRef === packet.signature &&
            cached.senderIDRef === packet.senderID &&
            cached.announcement is com.bitchat.android.model.IdentityAnnouncement
        ) {
            cached.announcement
        } else {
            AnnouncementIdentityValidator.verify(
                packet = packet,
                claimedPeerID = peerID,
                nowMs = now,
                allowHistorical = isHistoricalSyncAnnounce
            ) { signature, data, key ->
                delegate?.verifyEd25519Signature(signature, data, key) ?: false
            }
        }
        if (announcement == null) {
            Log.w(TAG, "Rejecting malformed, unbound, or invalidly signed ANNOUNCE from ${peerID.take(8)}")
            return AnnounceHandlingResult.Rejected
        }

        val persistedSigningKey = delegate?.getAuthenticatedSigningKey(announcement.noisePublicKey)
        val matchesAuthenticatedSigningKey = persistedSigningKey != null &&
            persistedSigningKey.contentEquals(announcement.signingPublicKey)
        val existingPeer = delegate?.getPeerInfo(peerID)
            ?: delegate?.getHistoricalPeerInfo(peerID)

        val trustDecision = protocolEvaluateAnnounceTrust(
            hasSignature = true,
            signatureValid = true,
            existingNoiseKey = existingPeer?.noisePublicKey,
            announcedNoiseKey = announcement.noisePublicKey,
            existingSigningKey = existingPeer?.signingPublicKey,
            authenticatedSigningKey = persistedSigningKey,
            announcedSigningKey = announcement.signingPublicKey
        )
        if (trustDecision != AnnounceTrustDecision.VERIFIED) {
            Log.w(TAG, "Rejecting ANNOUNCE from ${peerID.take(8)} ($trustDecision)")
            return AnnounceHandlingResult.Rejected
        }
        
        // Extract nickname and public keys from TLV data
        val nickname = PeerNickname.orAnonymous(announcement.nickname, peerID)
        val noisePublicKey = announcement.noisePublicKey
        val signingPublicKey = announcement.signingPublicKey

        if (isHistoricalSyncAnnounce) {
            val recorded = delegate?.recordHistoricalPeerFromVerifiedAnnouncement(
                peerID = peerID,
                nickname = nickname,
                noisePublicKey = noisePublicKey,
                signingPublicKey = signingPublicKey,
                announcedAtMs = packetTs,
                forceReplace = matchesAuthenticatedSigningKey
            ) ?: false
            if (!recorded) {
                return AnnounceHandlingResult.Rejected
            }
            Log.d(TAG, "Recorded historical signing key from sync announce for $peerID ($nickname)")
            return AnnounceHandlingResult.HistoricalAccepted
        }
        
        // Update peer info with verification status through new method
        val isFirstAnnounce = delegate?.updatePeerInfoFromVerifiedAnnouncement(
            peerID = peerID,
            nickname = nickname,
            noisePublicKey = noisePublicKey,
            signingPublicKey = signingPublicKey,
            isVerified = true,
            capabilities = announcement.capabilities,
            bridgeGeohash = announcement.bridgeGeohash,
            announcementAtMs = packetTs
        ) ?: false

        try {
            MeshBridgeTraffic.handler?.onVerifiedAnnouncement(peerID, announcement)
        } catch (_: Exception) { }

        RoutePlanner.noteInboundActivity(peerID)

        // Update mesh graph from verified announcement (TLV 0x04 directNeighbors + TLV 0x05 v2 capability)
        try {
            com.bitchat.android.services.meshgraph.MeshGraphService.getInstance()
                .updateFromAnnouncement(
                    originPeerID = peerID,
                    originNickname = nickname,
                    neighborsOrNull = announcement.directNeighbors,
                    timestamp = packet.timestamp,
                    hasCapabilitiesTlv = announcement.capabilities != null
                )
        } catch (_: Exception) { }

        Log.d(TAG, "Verified announce from $peerID ($nickname)")
        return AnnounceHandlingResult.Accepted(isFirstAnnounce)
    }
    
    /** Validates and dispatches a `NOSTR_CARRIER` (0x28) payload to the bridge/gateway runtime. */
    suspend fun handleNostrCarrier(routed: RoutedPacket, directedToUs: Boolean): Boolean {
        val peerID = routed.peerID ?: return false
        if (peerID == myPeerID) return false
        val handler = MeshBridgeTraffic.handler
        // Builds without bridge/gateway (e.g. Wear OS) still relay valid broadcast carriers
        // after strict TLV framing, addressing-mode, and geohash checks.
        if (handler == null) {
            val carrier = com.bitchat.android.model.NostrCarrierPacket.decode(routed.packet.payload)
                ?: return false
            return !directedToUs && !carrier.direction.isDirected && carrier.hasValidGeohash()
        }
        return handler.onNostrCarrier(routed.packet.payload, peerID, directedToUs)
    }

    /**
     * Verifies a directed `NOSTR_CARRIER` (0x28) addressed to another peer before relaying.
     *
     * Phones run full structural, kind, geohash, freshness, tag-matching, and Schnorr signature
     * verification through the bounded runtime queue without depositing or injecting locally.
     * Builds without the Nostr/secp256k1 stack (Wear OS) fail closed on TLV framing, directed
     * addressing mode, and canonical geohash.
     */
    suspend fun handleNostrCarrierForRelay(routed: RoutedPacket): Boolean {
        val peerID = routed.peerID ?: return false
        if (peerID == myPeerID) return false
        val handler = MeshBridgeTraffic.handler
        if (handler == null) {
            val carrier = com.bitchat.android.model.NostrCarrierPacket.decode(routed.packet.payload)
                ?: return false
            return carrier.direction.isDirected && carrier.hasValidGeohash()
        }
        return handler.verifyDirectedNostrCarrierForRelay(routed.packet.payload, peerID)
    }

    /**
     * Handle broadcast or private message.
     * Returns false when the packet was rejected (e.g. stale/future broadcast or unverified sender).
     */
    suspend fun handleMessage(routed: RoutedPacket): Boolean {
        val packet = routed.packet
        val peerID = routed.peerID ?: "unknown"
        if (peerID == myPeerID) return false
        val isFileTransfer = MessageType.fromValue(packet.type) == MessageType.FILE_TRANSFER
        if (isFileTransfer) {
            val localIdBytes = hexStringToByteArray(myPeerID)
            if (protocolIsFileTransferSelfEcho(packet.senderID, localIdBytes, isRsr = packet.isRsr, ttl = packet.ttl)) {
                return false
            }
            val deliveryPlan = protocolPlanIncomingFileDelivery(
                recipientId = packet.recipientID,
                localPeerId = localIdBytes,
                isRsr = packet.isRsr
            ) ?: return true
            val activePeer = delegate?.getPeerInfo(peerID)
            val senderNickname = activePeer?.nickname ?: delegate?.getPeerNickname(peerID)
            if (activePeer != null && senderNickname != null) {
                Log.d(TAG, "Received file transfer from $senderNickname")
                delegate?.updatePeerNickname(peerID, senderNickname)
            }
            return if (deliveryPlan.isPrivateMessage) {
                handlePrivateMessage(packet, peerID)
                true
            } else {
                handleBroadcastMessage(routed)
            }
        }
        val activePeer = delegate?.getPeerInfo(peerID)
        val senderNickname = activePeer?.nickname ?: delegate?.getPeerNickname(peerID)
        if (activePeer != null && senderNickname != null) {
            Log.d(TAG, "Received message from $senderNickname")
            delegate?.updatePeerNickname(peerID, senderNickname)
        }
        
        val recipientID = packet.recipientID?.takeIf { !it.contentEquals(delegate?.getBroadcastRecipient()) }
        
        return if (recipientID == null) {
            // BROADCAST MESSAGE
            handleBroadcastMessage(routed)
        } else if (recipientID.toHexString() == myPeerID) {
            // PRIVATE MESSAGE FOR US
            handlePrivateMessage(packet, peerID)
            true
        } else {
            true
        }
        // Message relay is now handled by centralized PacketRelayManager
    }

    /**
     * Ingest a push-to-talk frame from a Noise session. One that names a private group is played
     * there and nowhere else: without permission it is dropped, never shown as a direct message.
     */
    private fun handlePrivateVoiceFrame(
        peerID: String,
        remoteStaticKey: ByteArray,
        payload: ByteArray,
        timestampMs: Long
    ): Boolean {
        val groupID = (VoiceBurstPacket.decode(payload) ?: return false).groupID
        if (groupID != null) {
            val route = MeshGroupTraffic.handler?.groupVoiceRoute(remoteStaticKey, groupID)
                ?: return true
            return LiveVoiceManager.getInstance(appContext)
                .handleGroupFrame(peerID, route, payload, timestampMs)
        }
        return LiveVoiceManager.getInstance(appContext).handleFrame(
            peerID = peerID,
            nickname = delegate?.getPeerNickname(peerID) ?: peerID,
            scope = LiveVoiceScope.DIRECT_MESSAGE,
            payload = payload,
            timestampMs = timestampMs
        )
    }

    /** Validate and ingest an ephemeral public push-to-talk frame. */
    fun handlePublicVoiceFrame(routed: RoutedPacket): Boolean {
        val packet = routed.packet
        val peerID = routed.peerID ?: return false
        if (peerID == myPeerID) return true
        val recipient = packet.recipientID
        if (recipient != null && !recipient.contentEquals(delegate?.getBroadcastRecipient())) return false
        if (packet.timestamp > Long.MAX_VALUE.toULong()) return false
        val nowMs = System.currentTimeMillis().coerceAtLeast(0L).toULong()
        if (!liveVoicePublicFrameFresh(packet.timestamp, nowMs)) return false
        val peerInfo = delegate?.getPeerInfo(peerID)
        if (peerInfo == null || !peerInfo.isVerifiedNickname) return false
        RoutePlanner.noteInboundActivity(peerID)
        // Hidden from the user, but still valid traffic that others may want relayed
        if (delegate?.isPeerBlocked(peerID, null) == true) return true
        return LiveVoiceManager.getInstance(appContext).handleFrame(
            peerID = peerID,
            nickname = delegate?.getPeerNickname(peerID) ?: peerID,
            scope = LiveVoiceScope.PUBLIC_MESH,
            payload = packet.payload,
            timestampMs = packet.timestamp.toLong()
        )
    }
    
    /** Validate and ingest an ephemeral public live video packet (same rules as live voice). */
    fun handlePublicVideoFrame(routed: RoutedPacket): Boolean {
        val packet = routed.packet
        val peerID = routed.peerID ?: return false
        if (peerID == myPeerID) return true
        val recipient = packet.recipientID
        val isBroadcast = recipient == null || recipient.contentEquals(delegate?.getBroadcastRecipient())
        // Media goes to everyone; a viewer's report goes to the streamer and nobody else.
        val isFeedback = com.bitchat.android.features.video.VideoBurstPacket.isFeedback(packet.payload)
        if (isBroadcast == isFeedback) return false
        if (packet.timestamp > Long.MAX_VALUE.toULong()) return false
        if (!liveVoicePublicFrameFresh(packet.timestamp, System.currentTimeMillis().coerceAtLeast(0L).toULong())) {
            return false
        }
        val peerInfo = delegate?.getPeerInfo(peerID)
        if (peerInfo == null || !peerInfo.isVerifiedNickname) return false
        if (isFeedback && recipient?.toHexString() != myPeerID) {
            // Someone else's report passing through: relay it if it is well formed, never read it.
            return com.bitchat.android.features.video.VideoBurstPacket.decode(packet.payload) != null
        }
        val sink = LiveVideoIngress.sink
            // No local player: relay only structurally valid packets.
            ?: return com.bitchat.android.features.video.VideoBurstPacket.decode(packet.payload) != null
        return sink.handleFrame(
            peerID = peerID,
            nickname = delegate?.getPeerNickname(peerID) ?: peerID,
            isPrivate = false,
            payload = packet.payload,
            timestampMs = packet.timestamp.toLong()
        )
    }

    /**
     * Handle broadcast message with freshness and verification enforcement
     */
    private suspend fun handleBroadcastMessage(routed: RoutedPacket): Boolean {
        val packet = routed.packet
        val peerID = routed.peerID ?: "unknown"

        // Enforce 6h MESSAGE / 15m FILE_TRANSFER broadcast age bounds with 2-minute future skew
        if (!BroadcastPacketPolicy.isFreshBroadcast(packet, clockMs())) {
            Log.w(TAG, "Dropping stale or future-dated broadcast packet type=${packet.type} from ${peerID.take(8)}")
            return false
        }
        
        // Enforce: only accept public messages from verified peers we know (live or historical 6h)
        val peerInfo = delegate?.getPeerInfo(peerID)
            ?: delegate?.getHistoricalPeerInfo(peerID)
        if (peerInfo == null || !peerInfo.isVerifiedNickname) {
            Log.w(TAG, "Dropping public message from unverified peer ${peerID.take(8)}")
            return false
        }
        val senderDisplayName = delegate?.getPeerNickname(peerID)
            ?: peerInfo.nickname.takeIf { it.isNotBlank() }
            ?: "unknown"
        RoutePlanner.noteInboundActivity(peerID)
        // Hidden from the user, but still valid traffic that others may want relayed
        val isBlocked = delegate?.isPeerBlocked(peerID, null) == true
        
        try {
            // Try file packet first (voice, image, etc.) and log outcome for FILE_TRANSFER
            val isFileTransfer = com.bitchat.android.protocol.MessageType.fromValue(packet.type) == com.bitchat.android.protocol.MessageType.FILE_TRANSFER
            val file = com.bitchat.android.model.BitchatFilePacket.decode(packet.payload)
            if (file != null) {
                val validation = com.bitchat.android.features.file.FileUtils.validateIncomingFile(file)
                if (validation !is IncomingFileValidationResult.Accepted) {
                    Log.w(TAG, "Dropping invalid broadcast file transfer from ${peerID.take(8)}: $validation")
                    return false
                }
                if (isBlocked) return true
                val savedPath = com.bitchat.android.features.file.FileUtils.saveIncomingFile(appContext, file)
                val message = BitchatMessage(
                    id = PacketIdUtil.computeIdHex(packet).uppercase(),
                    sender = senderDisplayName,
                    content = savedPath,
                    type = com.bitchat.android.features.file.FileUtils.messageTypeForMime(file.mimeType),
                    senderPeerID = peerID,
                    timestamp = Date(packet.timestamp.toLong())
                )
                if (!LiveVoiceManager.getInstance(appContext).absorbFinalizedVoiceNote(message) &&
                    LiveVideoIngress.sink?.absorbFinalizedVideo(message) != true
                ) {
                    delegate?.onMessageReceived(message)
                }
                return true
            } else if (isFileTransfer) {
                Log.w(TAG, "FILE_TRANSFER decode failed (broadcast) from ${peerID.take(8)}")
            }

            // Fallback: plain text
            val content = String(packet.payload, Charsets.UTF_8)
            val message = BitchatMessage(
                id = PacketIdUtil.computeIdHex(packet).uppercase(),
                sender = senderDisplayName,
                content = content,
                senderPeerID = peerID,
                timestamp = Date(packet.timestamp.toLong())
            )
            if (!isBlocked) delegate?.onMessageReceived(message)
            try {
                MeshBridgeTraffic.handler?.onAuthenticatedRadioMessage(
                    com.bitchat.android.model.MeshMessageIdentity.stableID(
                        peerID,
                        packet.timestamp.toLong(),
                        content
                    )
                )
            } catch (_: Exception) { }
            return true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to process broadcast message: ${e.message}")
            return false
        }
    }
    
    /**
     * Handle (decrypted) private message addressed to us
     */
    private suspend fun handlePrivateMessage(packet: BitchatPacket, peerID: String) {
        try {
            val isFileTransfer = com.bitchat.android.protocol.MessageType.fromValue(packet.type) ==
                com.bitchat.android.protocol.MessageType.FILE_TRANSFER
            val signatureIsValid = packet.signature != null &&
                delegate?.verifySignature(packet, peerID) == true

            // Migration fallback is visible to relays, so sender authenticity
            // is mandatory. Never accept an unsigned directed raw file.
            if (isFileTransfer && !signatureIsValid) {
                Log.w(TAG, "Unsigned or invalid signed private file from $peerID")
                return
            }

            // Preserve prior behavior for other directed packet types: verify
            // a signature whenever one is present.
            if (!isFileTransfer && packet.signature != null && !signatureIsValid) {
                Log.w(TAG, "Invalid signature for private message from $peerID")
                return
            }

            if (delegate?.isPeerBlocked(peerID, null) == true) {
                Log.d(TAG, "Ignoring directed packet type=${packet.type} from a blocked peer")
                return
            }

            // Try file packet first (voice, image, etc.) and log outcome for FILE_TRANSFER
            val file = com.bitchat.android.model.BitchatFilePacket.decode(packet.payload)
            if (file != null) {
                val validation = com.bitchat.android.features.file.FileUtils.validateIncomingFile(file)
                if (validation !is IncomingFileValidationResult.Accepted) {
                    Log.w(TAG, "Dropping invalid private file transfer from ${peerID.take(8)}: $validation")
                    return
                }
                val savedPath = com.bitchat.android.features.file.FileUtils.saveIncomingFile(appContext, file)
                val message = BitchatMessage(
                    id = java.util.UUID.randomUUID().toString().uppercase(),
                    sender = delegate?.getPeerNickname(peerID) ?: "unknown",
                    content = savedPath,
                    type = com.bitchat.android.features.file.FileUtils.messageTypeForMime(file.mimeType),
                    senderPeerID = peerID,
                    timestamp = Date(packet.timestamp.toLong()),
                    isPrivate = true,
                    recipientNickname = delegate?.getMyNickname()
                )
                Log.d(TAG, "📄 Saved incoming file to $savedPath")
                if (!LiveVoiceManager.getInstance(appContext).absorbFinalizedVoiceNote(message) &&
                    LiveVideoIngress.sink?.absorbFinalizedVideo(message) != true
                ) {
                    delegate?.onMessageReceived(message)
                }
                return
            } else if (isFileTransfer) {
                Log.w(TAG, "⚠️ FILE_TRANSFER decode failed (private) from ${peerID.take(8)} payloadSize=${packet.payload.size}")
            }

            // Fallback: plain text
            val message = BitchatMessage(
                sender = delegate?.getPeerNickname(peerID) ?: "unknown",
                content = String(packet.payload, Charsets.UTF_8),
                senderPeerID = peerID,
                timestamp = Date(packet.timestamp.toLong())
            )
            delegate?.onMessageReceived(message)

        } catch (e: Exception) {
            Log.e(TAG, "Failed to process private message from $peerID: ${e.message}")
        }
    }

    
    
    /**
     * Handle leave message
     */
    suspend fun handleLeave(routed: RoutedPacket) {
        val packet = routed.packet
        val peerID = routed.peerID ?: "unknown"
        val content = String(packet.payload, Charsets.UTF_8)
        
        if (content.startsWith("#")) {
            // Channel leave
            delegate?.onChannelLeave(content, peerID)
        } else {
            // Peer disconnect
            delegate?.removePeer(peerID)
        }
        
        // Leave message relay is now handled by centralized PacketRelayManager
    }
    
    /**
     * Get debug information
     */
    fun getDebugInfo(): String {
        return buildString {
            appendLine("=== Message Handler Debug Info ===")
            appendLine("Handler Scope Active: ${handlerScope.isActive}")
            appendLine("My Peer ID: $myPeerID")
        }
    }
    
    private fun hexStringToByteArray(hexString: String): ByteArray =
        MeshPacketUtils.hexStringToByteArray(hexString)

    /**
     * Shutdown the handler
     */
    fun shutdown() {
        earlyCiphertextBuffer.clear()
        handlerScope.cancel()
    }

    /**
     * Handle favorite/unfavorite notification received over mesh as a private message,
     * enforcing `bitchat-core` cross-key binding admission (never binds unsigned bare `npub` over BLE).
     */
    private fun handleFavoriteNotificationFromMesh(
        content: String,
        fromPeerID: String,
        authenticatedRemoteStaticKey: ByteArray? = null
    ) {
        try {
            val control = FavoriteControlMessage.parse(content) ?: return

            val peerInfo = delegate?.getPeerInfo(fromPeerID)
            val noiseKey = authenticatedRemoteStaticKey?.takeIf { it.size == 32 }
                ?: peerInfo?.noisePublicKey
            if (noiseKey != null && noiseKey.size == 32) {
                val favs = com.bitchat.android.favorites.FavoritesPersistenceService.shared
                val existingOwner = control.npub?.let { favs.findNoiseKey(it) }
                val existingStoredNpub = favs.getFavoriteStatus(noiseKey)?.peerNostrPublicKey
                val localNoiseKey = delegate?.getLocalNoisePublicKey()
                    ?.takeIf { it.size == 32 }
                    ?: ByteArray(32)
                val blocked = delegate?.isPeerBlocked(fromPeerID, noiseKey) == true ||
                    (control.npub != null && delegate?.isPeerBlocked(control.npub, null) == true)
                val authenticatedSigningKey = delegate?.getAuthenticatedSigningKey(noiseKey)
                val admission = com.bitchat.core.nostrEvaluateInboundFavoriteControl(
                    com.bitchat.core.FavoriteControlAdmissionInputFfi(
                        content = content,
                        transport = com.bitchat.core.FavoriteControlTransportFfi.BleMesh(
                            senderNoisePublicKey = noiseKey
                        ),
                        localNoisePublicKey = localNoiseKey,
                        isSenderBlocked = blocked,
                        storesLoaded = true,
                        existingNpubOwnerNoiseKey = existingOwner,
                        existingStoredNostrPubkeyForTarget = existingStoredNpub,
                        isLocallyKnownContact = true,
                        pinnedSigningKey = peerInfo?.signingPublicKey,
                        authenticatedNoiseSigningKey = authenticatedSigningKey
                    )
                )
                if (admission !is com.bitchat.core.FavoriteControlAdmissionFfi.Admit) {
                    Log.w(TAG, "Rejected mesh favorite control from ${fromPeerID.take(8)}: $admission")
                    return
                }

                val changed = favs.updatePeerFavoritedUs(noiseKey, admission.isFavorite)
                admission.bindNostrNpub?.let { verifiedNpub ->
                    favs.updateNostrPublicKey(noiseKey, verifiedNpub)
                    favs.updateNostrPublicKeyForPeerID(fromPeerID, verifiedNpub)
                }
                // A repeated control (e.g. re-sent on reconnect) changes nothing worth announcing.
                if (!changed) return

                val rel = favs.getFavoriteStatus(noiseKey)
                val peerNickname = peerInfo?.nickname ?: delegate?.getPeerNickname(fromPeerID) ?: fromPeerID
                val notice = delegate?.favoriteNotice(control, peerNickname, weFavoriteThem = rel?.isFavorite == true)
                    ?: return
                val sys = com.bitchat.android.model.BitchatMessage.appNotice(notice)
                delegate?.onMessageReceived(sys)

                // Mirror the notice into the private conversation so it's visible while chatting
                try {
                    val conversationID = com.bitchat.android.services.ContactDirectory
                        .canonicalConversationId(fromPeerID)
                    val sysPrivate = com.bitchat.android.model.BitchatMessage.appNotice(
                        content = notice,
                        isPrivate = true,
                        senderPeerID = conversationID
                    )
                    delegate?.onMessageReceived(sysPrivate)
                    if (admission.isFavorite) {
                        delegate?.onPeerFavoritedUs(
                            conversationID = conversationID,
                            senderNickname = peerNickname,
                            isMutual = rel?.isFavorite == true
                        )
                    }
                } catch (_: Exception) {
                    // Best-effort; public notice already delivered
                }
            }
        } catch (_: Exception) {
            // Best-effort; ignore errors
        }
    }
}

/**
 * Delegate interface for message handler callbacks
 */
interface MessageHandlerDelegate {
    // Peer management
    fun addOrUpdatePeer(peerID: String, nickname: String): Boolean
    fun removePeer(peerID: String)
    fun updatePeerNickname(peerID: String, nickname: String)
    fun getPeerNickname(peerID: String): String?
    fun getNetworkSize(): Int
    fun getMyNickname(): String?
    fun getPeerInfo(peerID: String): PeerInfo?
    /** Whether the user blocked this peer. [noisePublicKey] is its authenticated key, if there is one. */
    fun isPeerBlocked(peerID: String, noisePublicKey: ByteArray?): Boolean = false
    fun getHistoricalPeerInfo(peerID: String): PeerInfo? = null
    fun recordHistoricalPeerFromVerifiedAnnouncement(
        peerID: String,
        nickname: String,
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
        announcedAtMs: Long,
        forceReplace: Boolean = false
    ): Boolean = false
    fun updatePeerInfoFromVerifiedAnnouncement(
        peerID: String,
        nickname: String,
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
        isVerified: Boolean,
        capabilities: com.bitchat.android.model.PeerCapabilities? = null,
        bridgeGeohash: String? = null,
        announcementAtMs: Long = System.currentTimeMillis()
    ): Boolean
    
    // Packet operations
    fun sendPacket(packet: BitchatPacket)
    fun relayPacket(routed: RoutedPacket)
    fun getBroadcastRecipient(): ByteArray
    
    // Cryptographic operations
    fun getLocalNoisePublicKey(): ByteArray? = null
    fun isNoiseMessageRateLimited(peerID: String): Boolean = false
    fun verifySignature(packet: BitchatPacket, peerID: String): Boolean
    fun encryptForPeer(data: ByteArray, recipientPeerID: String): ByteArray?
    fun decryptFromPeer(
        encryptedData: ByteArray,
        senderPeerID: String
    ): com.bitchat.android.noise.NoiseDecryptionResult?
    fun decryptFromPeerOrFailure(
        encryptedData: ByteArray,
        senderPeerID: String
    ): Pair<com.bitchat.android.noise.NoiseDecryptionResult?, String?>? = null
    fun verifyEd25519Signature(signature: ByteArray, data: ByteArray, publicKey: ByteArray): Boolean
    fun getAuthenticatedSigningKey(noisePublicKey: ByteArray): ByteArray? = null
    
    // Noise protocol operations
    fun hasNoiseSession(peerID: String): Boolean
    fun hasAnyNoiseSession(peerID: String): Boolean = hasNoiseSession(peerID)
    fun isAwaitingResponderHandshakeCompletion(peerID: String): Boolean = false
    fun hasOtherTransportNoiseSession(peerID: String): Boolean = false
    fun initiateNoiseHandshake(peerID: String)
    fun removeNoiseSession(peerID: String) {}
    fun onAuthenticatedPeerStateReceived(
        peerID: String,
        state: AuthenticatedPeerState,
        authenticatedSession: com.bitchat.android.noise.AuthenticatedNoiseSession
    ) {}
    
    // Message operations
    fun decryptChannelMessage(encryptedContent: ByteArray, channel: String): String?

    /** Whether a message with this ID has already been received or sent here. */
    fun hasMessage(messageID: String): Boolean

    // Callbacks
    fun onMessageReceived(message: BitchatMessage)
    fun onChannelLeave(channel: String, fromPeer: String)
    fun onDeliveryAckReceived(messageID: String, peerID: String)
    fun onReadReceiptReceived(messageID: String, peerID: String)
    fun onVerifyChallengeReceived(peerID: String, payload: ByteArray, timestampMs: Long)
    fun onVerifyResponseReceived(peerID: String, payload: ByteArray, timestampMs: Long)
    fun onGroupInviteReceived(
        peerID: String,
        authenticatedRemoteStaticKey: ByteArray,
        payload: ByteArray
    ) {}
    fun onGroupKeyUpdateReceived(
        peerID: String,
        authenticatedRemoteStaticKey: ByteArray,
        payload: ByteArray
    ) {}
    fun onGroupMessageReceived(payload: ByteArray, timestampMs: Long) {}
    fun onPeerFavoritedUs(conversationID: String, senderNickname: String, isMutual: Boolean) {}
    /** The chat line that says [peerName] favorited us, or no longer does. */
    fun favoriteNotice(control: FavoriteControlMessage, peerName: String, weFavoriteThem: Boolean): String =
        control.notice(peerName, weFavoriteThem)
}
