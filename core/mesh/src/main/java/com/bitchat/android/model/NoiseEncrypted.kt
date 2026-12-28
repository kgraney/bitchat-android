package com.bitchat.android.model

import android.os.Parcelable
import com.bitchat.core.NoisePayload as CoreNoisePayload
import com.bitchat.core.NoisePayloadType as CoreNoisePayloadType
import com.bitchat.core.PrivateMessagePacket as CorePrivateMessagePacket
import com.bitchat.core.WireException
import com.bitchat.core.decodeNoisePayload
import com.bitchat.core.decodePrivateMessage
import com.bitchat.core.encodeNoisePayload
import com.bitchat.core.encodePrivateMessage
import kotlinx.parcelize.Parcelize

/**
 * Noise encrypted payload types and handling backed by shared Rust `bitchat-core`.
 */

/**
 * Types of payloads embedded within noiseEncrypted messages
 * Matches iOS NoisePayloadType exactly
 */
enum class NoisePayloadType(val value: UByte) {
    PRIVATE_MESSAGE(0x01u),     // Private chat message with TLV encoding
    READ_RECEIPT(0x02u),        // Message was read
    DELIVERED(0x03u),           // Message was delivered
    GROUP_INVITE(0x06u),        // Admin-signed private-group state
    GROUP_KEY_UPDATE(0x07u),    // Admin-signed roster or key change, or a key request
    VOICE_FRAME(0x08u),         // Ephemeral live push-to-talk frame
    VIDEO_FRAME(0x0Au),         // Ephemeral live video packet
    VERIFY_CHALLENGE(0x10u),    // Verification challenge
    VERIFY_RESPONSE(0x11u),     // Verification response
    FILE_TRANSFER(0x20u),
    /** Authenticated capabilities + Ed25519 binding for the current Noise generation. */
    PEER_STATE(0x21u),
    /** Cross-key signed Nostr route exchange inside an authenticated Noise session. */
    NOSTR_ROUTE_EXCHANGE(0x22u);

    internal fun toCore(): CoreNoisePayloadType? = when (this) {
        PRIVATE_MESSAGE -> CoreNoisePayloadType.PRIVATE_MESSAGE
        READ_RECEIPT -> CoreNoisePayloadType.READ_RECEIPT
        DELIVERED -> CoreNoisePayloadType.DELIVERED
        GROUP_INVITE -> CoreNoisePayloadType.GROUP_INVITE
        GROUP_KEY_UPDATE -> CoreNoisePayloadType.GROUP_KEY_UPDATE
        VOICE_FRAME -> CoreNoisePayloadType.VOICE_FRAME
        VIDEO_FRAME -> null
        VERIFY_CHALLENGE -> CoreNoisePayloadType.VERIFY_CHALLENGE
        VERIFY_RESPONSE -> CoreNoisePayloadType.VERIFY_RESPONSE
        FILE_TRANSFER -> CoreNoisePayloadType.PRIVATE_FILE
        PEER_STATE -> CoreNoisePayloadType.AUTHENTICATED_PEER_STATE
        NOSTR_ROUTE_EXCHANGE -> CoreNoisePayloadType.NOSTR_ROUTE_EXCHANGE
    }

    companion object {
        // #1434 prerelease iOS builds briefly emitted private files as 0x09. Keep this
        // decode-only: every NoisePayload constructed by Android still encodes FILE_TRANSFER as
        // its canonical 0x20 value, so the compatibility alias cannot leak into new traffic.
        private val PRERELEASE_FILE_TRANSFER_RAW_VALUE = 0x09u.toUByte()

        fun fromValue(value: UByte): NoisePayloadType? {
            return if (value == PRERELEASE_FILE_TRANSFER_RAW_VALUE) {
                FILE_TRANSFER
            } else {
                values().find { it.value == value }
            }
        }

        internal fun fromCore(core: CoreNoisePayloadType): NoisePayloadType? = when (core) {
            CoreNoisePayloadType.PRIVATE_MESSAGE -> PRIVATE_MESSAGE
            CoreNoisePayloadType.READ_RECEIPT -> READ_RECEIPT
            CoreNoisePayloadType.DELIVERED -> DELIVERED
            CoreNoisePayloadType.GROUP_INVITE -> GROUP_INVITE
            CoreNoisePayloadType.GROUP_KEY_UPDATE -> GROUP_KEY_UPDATE
            CoreNoisePayloadType.VOICE_FRAME -> VOICE_FRAME
            CoreNoisePayloadType.VERIFY_CHALLENGE -> VERIFY_CHALLENGE
            CoreNoisePayloadType.VERIFY_RESPONSE -> VERIFY_RESPONSE
            CoreNoisePayloadType.PRIVATE_FILE -> FILE_TRANSFER
            CoreNoisePayloadType.AUTHENTICATED_PEER_STATE -> PEER_STATE
            CoreNoisePayloadType.NOSTR_ROUTE_EXCHANGE -> NOSTR_ROUTE_EXCHANGE
            else -> null
        }
    }
}

/**
 * Helper class for creating and parsing Noise payloads
 * Matches iOS NoisePayload helper exactly
 */
@Parcelize
data class NoisePayload(
    val type: NoisePayloadType,
    val data: ByteArray
) : Parcelable {

    /**
     * Encode payload with type prefix via `bitchat-core`.
     * Format: [type_byte][payload_data]
     */
    fun encode(): ByteArray {
        val coreType = type.toCore()
        if (coreType != null) {
            return encodeNoisePayload(CoreNoisePayload(coreType, data))
        }
        val out = ByteArray(1 + data.size)
        out[0] = type.value.toByte()
        System.arraycopy(data, 0, out, 1, data.size)
        return out
    }

    companion object {
        /**
         * Decode payload from data via `bitchat-core`.
         * Expects: [type_byte][payload_data]
         */
        fun decode(data: ByteArray): NoisePayload? {
            if (data.isNotEmpty() && data[0].toUByte() == NoisePayloadType.VIDEO_FRAME.value) {
                return NoisePayload(NoisePayloadType.VIDEO_FRAME, data.copyOfRange(1, data.size))
            }
            return try {
                val decoded = decodeNoisePayload(data)
                val mappedType = NoisePayloadType.fromCore(decoded.payloadType) ?: return null
                NoisePayload(mappedType, decoded.data)
            } catch (_: WireException) {
                null
            }
        }
    }

    // Override equals and hashCode since we use ByteArray
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false
        
        other as NoisePayload
        
        if (type != other.type) return false
        if (!data.contentEquals(other.data)) return false
        
        return true
    }

    override fun hashCode(): Int {
        var result = type.hashCode()
        result = 31 * result + data.contentHashCode()
        return result
    }
}

/**
 * Private message packet with TLV encoding backed by `bitchat-core`.
 */
@Parcelize
data class PrivateMessagePacket(
    val messageID: String,
    val content: String
) : Parcelable {

    /**
     * Encode to TLV binary data: `[type][length][value]` for each field, lengths big-endian.
     *
     * Returns null if a field does not fit. [allowExtendedContent] opts in to content beyond
     * 255 bytes, which older clients cannot read.
     */
    fun encode(allowExtendedContent: Boolean = false): ByteArray? {
        return try {
            encodePrivateMessage(
                CorePrivateMessagePacket(messageId = messageID, content = content),
                allowExtendedContent
            )
        } catch (_: WireException) {
            null
        }
    }

    companion object {
        private const val MAX_SHORT_VALUE_BYTES = 255

        /** Longest text every client can read in a private message, in UTF-8 bytes. */
        const val MAX_PLAIN_CONTENT_BYTES = MAX_SHORT_VALUE_BYTES

        /** Decode from TLV binary data. Unknown, repeated or malformed fields reject the message. */
        fun decode(data: ByteArray): PrivateMessagePacket? {
            return try {
                val decoded = decodePrivateMessage(data)
                PrivateMessagePacket(messageID = decoded.messageId, content = decoded.content)
            } catch (_: WireException) {
                null
            }
        }
    }

    override fun toString(): String {
        return "PrivateMessagePacket(messageID='$messageID', content='${content.take(50)}${if (content.length > 50) "..." else ""}')"
    }
}

/**
 * Read receipt data class for transport compatibility
 */
@Parcelize
data class ReadReceipt(
    val originalMessageID: String,
    val readerPeerID: String? = null
) : Parcelable
