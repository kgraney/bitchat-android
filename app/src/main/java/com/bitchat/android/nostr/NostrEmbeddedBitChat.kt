package com.bitchat.android.nostr

import android.util.Base64
import android.util.Log
import com.bitchat.android.mesh.MeshPacketUtils
import com.bitchat.android.model.NoisePayloadType
import com.bitchat.android.model.RemoteMediaReference
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.services.ContactIdentityResolver
import com.bitchat.android.util.toHexString
import com.bitchat.core.NoisePayloadType as CoreNoisePayloadType
import com.bitchat.core.NostrException
import com.bitchat.core.nostrEncodeAckEmbedded
import com.bitchat.core.nostrEncodeAckEmbeddedNoRecipient
import com.bitchat.core.nostrEncodePmEmbedded
import com.bitchat.core.nostrEncodePmEmbeddedNoRecipient

/**
 * BitChat-over-Nostr Adapter backed by shared Rust `bitchat-core`.
 */
object NostrEmbeddedBitChat {

    private const val TAG = "NostrEmbeddedBitChat"
    private const val SENDER_ID_SIZE = 8

    /**
     * Build a `bitchat1:` base64url-encoded BitChat packet carrying a private message for Nostr DMs.
     */
    fun encodePMForNostr(
        content: String,
        messageID: String,
        recipientPeerID: String,
        senderPeerID: String
    ): String? {
        return try {
            nostrEncodePmEmbedded(
                content = content,
                messageId = messageID,
                recipientPeerIdHex = toWirePeerIdHex(normalizeRecipientPeerID(recipientPeerID)),
                senderPeerIdHex = toWirePeerIdHex(senderPeerID),
                timestampMillis = System.currentTimeMillis().toULong(),
                allowExtendedContent = RemoteMediaReference.parse(content) != null
            )
        } catch (e: NostrException) {
            Log.e(TAG, "Failed to encode PM for Nostr: ${e.message}")
            null
        } catch (e: Exception) {
            Log.e(TAG, "Failed to encode PM for Nostr: ${e.message}")
            null
        }
    }

    /**
     * Build a `bitchat1:` base64url-encoded BitChat packet carrying a delivery/read ack for Nostr DMs.
     */
    fun encodeAckForNostr(
        type: NoisePayloadType,
        messageID: String,
        recipientPeerID: String,
        senderPeerID: String
    ): String? {
        val coreAckType = toCoreAckType(type) ?: return null
        return try {
            nostrEncodeAckEmbedded(
                ackType = coreAckType,
                messageId = messageID,
                recipientPeerIdHex = toWirePeerIdHex(normalizeRecipientPeerID(recipientPeerID)),
                senderPeerIdHex = toWirePeerIdHex(senderPeerID),
                timestampMillis = System.currentTimeMillis().toULong()
            )
        } catch (e: NostrException) {
            Log.e(TAG, "Failed to encode ACK for Nostr: ${e.message}")
            null
        } catch (e: Exception) {
            Log.e(TAG, "Failed to encode ACK for Nostr: ${e.message}")
            null
        }
    }

    /**
     * Build a `bitchat1:` ACK (delivered/read) without an embedded recipient peer ID (geohash DMs).
     * `bitchat-core` populates `sender_id` with 8 fresh OS CSPRNG bytes per envelope.
     */
    fun encodeAckForNostrNoRecipient(
        type: NoisePayloadType,
        messageID: String
    ): String? {
        val coreAckType = toCoreAckType(type) ?: return null
        return try {
            nostrEncodeAckEmbeddedNoRecipient(
                ackType = coreAckType,
                messageId = messageID,
                timestampMillis = System.currentTimeMillis().toULong()
            )
        } catch (e: NostrException) {
            Log.e(TAG, "Failed to encode ACK for Nostr (no recipient): ${e.message}")
            null
        } catch (e: Exception) {
            Log.e(TAG, "Failed to encode ACK for Nostr (no recipient): ${e.message}")
            null
        }
    }

    /**
     * Build a `bitchat1:` payload without an embedded recipient peer ID (used for geohash DMs).
     * `bitchat-core` populates `sender_id` with 8 fresh OS CSPRNG bytes per envelope.
     */
    fun encodePMForNostrNoRecipient(
        content: String,
        messageID: String
    ): String? {
        return try {
            nostrEncodePmEmbeddedNoRecipient(
                content = content,
                messageId = messageID,
                timestampMillis = System.currentTimeMillis().toULong(),
                allowExtendedContent = RemoteMediaReference.parse(content) != null
            )
        } catch (e: NostrException) {
            Log.e(TAG, "Failed to encode PM for Nostr (no recipient): ${e.message}")
            null
        } catch (e: Exception) {
            Log.e(TAG, "Failed to encode PM for Nostr (no recipient): ${e.message}")
            null
        }
    }

    /** Wraps a signed private-group state or key request for the member who owns [recipientPubkeyHex]. */
    fun encodeGroupStateForNostr(
        type: NoisePayloadType,
        payload: ByteArray,
        recipientPubkeyHex: String,
        senderPeerID: String
    ): String? {
        if (type != NoisePayloadType.GROUP_INVITE && type != NoisePayloadType.GROUP_KEY_UPDATE) {
            return null
        }
        return encodeGroupPacket(
            MessageType.NOISE_ENCRYPTED,
            byteArrayOf(type.value.toByte()) + payload,
            recipientPubkeyHex,
            senderPeerID
        )
    }

    /** Wraps an already encrypted private-group message for one member. */
    fun encodeGroupMessageForNostr(
        payload: ByteArray,
        recipientPubkeyHex: String,
        senderPeerID: String
    ): String? =
        encodeGroupPacket(MessageType.GROUP_MESSAGE, payload, recipientPubkeyHex, senderPeerID)

    private fun encodeGroupPacket(
        type: MessageType,
        payload: ByteArray,
        recipientPubkeyHex: String,
        senderPeerID: String
    ): String? = try {
        BitchatPacket(
            version = if (payload.size > 0xffff) 2u else 1u,
            type = type.value,
            senderID = MeshPacketUtils.hexStringToByteArray(senderPeerID),
            recipientID = MeshPacketUtils.hexStringToByteArray(recipientPubkeyHex.take(2 * SENDER_ID_SIZE)),
            timestamp = System.currentTimeMillis().toULong(),
            payload = payload,
            signature = null,
            ttl = com.bitchat.android.util.AppConstants.MESSAGE_TTL_HOPS
        ).toBinaryData()?.let { "bitchat1:" + base64URLEncode(it) }
    } catch (e: Exception) {
        Log.e(TAG, "Failed to encode group payload for Nostr: ${e.message}")
        null
    }

    private fun toCoreAckType(type: NoisePayloadType): CoreNoisePayloadType? = when (type) {
        NoisePayloadType.DELIVERED -> CoreNoisePayloadType.DELIVERED
        NoisePayloadType.READ_RECEIPT -> CoreNoisePayloadType.READ_RECEIPT
        else -> null
    }

    private fun toWirePeerIdHex(peerID: String): String =
        MeshPacketUtils.hexStringToByteArray(peerID).toHexString()

    /**
     * Normalize recipient peer ID (matches iOS implementation)
     */
    private fun normalizeRecipientPeerID(recipientPeerID: String): String {
        val clean = recipientPeerID.trim().lowercase()
        return when {
            ContactIdentityResolver.isNoiseKeyHex(clean) ->
                ContactIdentityResolver.peerIdForNoiseKeyHex(clean) ?: clean
            ContactIdentityResolver.isMeshPeerId(clean) -> clean
            else -> recipientPeerID
        }
    }

    /**
     * Base64url encode without padding (matches iOS implementation)
     */
    private fun base64URLEncode(data: ByteArray): String {
        val b64 = Base64.encodeToString(data, Base64.NO_WRAP)
        return b64
            .replace("+", "-")
            .replace("/", "_")
            .replace("=", "")
    }
}
