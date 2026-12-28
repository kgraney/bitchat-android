package com.bitchat.android.protocol

import android.os.Parcelable
import android.util.Log
import com.bitchat.core.WireException
import com.bitchat.core.androidCompatDecodeLimits
import com.bitchat.core.decodePacketWithLimits
import com.bitchat.core.encodePacket
import com.bitchat.core.encodePacketForSigning
import com.bitchat.core.signingPreimagesForVerification as coreSigningPreimagesForVerification
import com.bitchat.core.BitchatPacket as CoreBitchatPacket
import com.bitchat.core.WirePayloadEncoding as CoreWirePayloadEncoding
import kotlinx.parcelize.IgnoredOnParcel
import kotlinx.parcelize.Parcelize

/**
 * Message types - exact same as iOS version with Noise Protocol support
 */
enum class MessageType(val value: UByte) {
    ANNOUNCE(0x01u),
    MESSAGE(0x02u),  // All user messages (private and broadcast)
    LEAVE(0x03u),
    NOISE_HANDSHAKE(0x10u),  // Noise handshake
    NOISE_ENCRYPTED(0x11u),  // Noise encrypted transport message
    FRAGMENT(0x20u), // Fragmentation for large packets
    REQUEST_SYNC(0x21u), // GCS-based sync request
    FILE_TRANSFER(0x22u), // New: File transfer packet (BLE voice notes, etc.)
    BOARD_POST(0x23u), // Signed notice or its deletion; carried by gossip sync until it expires
    GROUP_MESSAGE(0x25u), // Opaque private-group ciphertext broadcast
    NOSTR_CARRIER(0x28u), // Signed Nostr event ferried across mesh for gateway/bridge
    VOICE_FRAME(0x29u), // Ephemeral live push-to-talk frame; never added to gossip sync
    VIDEO_FRAME(0x2Du); // Ephemeral live video packet; never added to gossip sync

    companion object {
        fun fromValue(value: UByte): MessageType? = when (value) {
            0x01u.toUByte() -> ANNOUNCE
            0x02u.toUByte() -> MESSAGE
            0x03u.toUByte() -> LEAVE
            0x10u.toUByte() -> NOISE_HANDSHAKE
            0x11u.toUByte() -> NOISE_ENCRYPTED
            0x20u.toUByte() -> FRAGMENT
            0x21u.toUByte() -> REQUEST_SYNC
            0x22u.toUByte() -> FILE_TRANSFER
            0x23u.toUByte() -> BOARD_POST
            0x25u.toUByte() -> GROUP_MESSAGE
            0x28u.toUByte() -> NOSTR_CARRIER
            0x29u.toUByte() -> VOICE_FRAME
            0x2Du.toUByte() -> VIDEO_FRAME
            else -> null
        }
    }
}

/**
 * Special recipient IDs - exact same as iOS version
 */
object SpecialRecipients {
    val BROADCAST = ByteArray(8) { 0xFF.toByte() }  // All 0xFF = broadcast
}

/**
 * Payload as it arrived on the wire, set by [BinaryProtocol.decode].
 *
 * Signatures cover a re-encoding of the packet, and verification re-encodes too.
 * DEFLATE output is not canonical and clients use different encoders
 * (java.util.zip.Deflater here, Apple's compression_encode_buffer on iOS), so
 * re-compressing can change the preimage and reject a valid packet. Reusing these
 * bytes also stops a relay, which re-encodes on TTL decrement, from substituting
 * its own encoding.
 *
 * [forPayload] ties the bytes to the payload they decode to: replace the payload
 * and the encoder compresses instead.
 *
 * Not a data class: generated equals/hashCode over ByteArray compares references.
 */
class WirePayload(
    val bytes: ByteArray,
    val compressed: Boolean,
    val forPayload: ByteArray
)

/**
 * Binary packet format - 100% backward compatible with iOS version
 *
 * Header (14 bytes for v1, 16 bytes for v2):
 * - Version: 1 byte
 * - Type: 1 byte
 * - TTL: 1 byte
 * - Timestamp: 8 bytes (UInt64, big-endian)
 * - Flags: 1 byte (bit 0: hasRecipient, bit 1: hasSignature, bit 2: isCompressed, bit 3: hasRoute,
 *   bit 4: isSyncReply; sent for iOS, ignored when received)
 * - PayloadLength: 2 bytes (v1) / 4 bytes (v2) (big-endian)
 *
 * Variable sections:
 * - SenderID: 8 bytes (fixed)
 * - RecipientID: 8 bytes (if hasRecipient flag set)
 * - Payload: Variable length (includes original size if compressed)
 * - Signature: 64 bytes (if hasSignature flag set)
 */
@Parcelize
data class BitchatPacket(
    val version: UByte = 1u,
    val type: UByte,
    val senderID: ByteArray,
    val recipientID: ByteArray? = null,
    val timestamp: ULong,
    val payload: ByteArray,
    var signature: ByteArray? = null,  // Changed from val to var for packet signing
    var ttl: UByte,
    var route: List<ByteArray>? = null, // Optional source route: ordered list of peerIDs (8 bytes each), not including sender and final recipient
    val isRsr: Boolean = false, // Request-Sync-Response flag (bit 4): link-local sync response, never relayed
    // Set by BinaryProtocol.decode. Not part of packet identity, so it stays out of
    // the parcel, equals and hashCode. Losing it only costs a re-compression.
    @IgnoredOnParcel val wirePayload: WirePayload? = null,
    // Marks a packet sent in answer to a sync request. iOS drops packets with an old timestamp
    // unless they are marked. Says how this copy travels, not what it is, so it is not signed and
    // not part of packet identity.
    @IgnoredOnParcel val isSyncReply: Boolean = false
) : Parcelable {

    // Transient per-instance verification cache to avoid redundant Ed25519 verifications
    // when SecurityManager validates a packet and MessageHandler immediately consumes it.
    // Validated against exact field references so any copy() or mutation invalidates it.
    @IgnoredOnParcel
    @Transient
    internal var cachedVerifiedAnnouncement: VerifiedAnnouncementCacheEntry? = null

    internal class VerifiedAnnouncementCacheEntry(
        val peerID: String,
        val payloadRef: ByteArray,
        val signatureRef: ByteArray?,
        val senderIDRef: ByteArray,
        val announcement: Any
    )

    constructor(
        type: UByte,
        ttl: UByte,
        senderID: String,
        payload: ByteArray
    ) : this(
        version = 1u,
        type = type,
        senderID = hexStringToByteArray(senderID),
        recipientID = null,
        timestamp = (System.currentTimeMillis()).toULong(),
        payload = payload,
        signature = null,
        ttl = ttl
    )

    fun toBinaryData(padding: Boolean = true): ByteArray? {
        return BinaryProtocol.encode(this, padding = padding)
    }

    /**
     * Create binary representation for signing (without signature and TTL fields)
     * TTL is excluded because it changes during packet relay operations
     */
    fun toBinaryDataForSigning(): ByteArray? = BinaryProtocol.encodeForSigning(this)

    companion object {
        fun fromBinaryData(data: ByteArray): BitchatPacket? {
            return BinaryProtocol.decode(data)
        }

        /**
         * Convert hex string peer ID to binary data (8 bytes) - exactly same as iOS
         */
        private fun hexStringToByteArray(hexString: String): ByteArray =
            com.bitchat.android.util.hexPeerIdToByteArray(hexString)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as BitchatPacket

        if (version != other.version) return false
        if (type != other.type) return false
        if (!senderID.contentEquals(other.senderID)) return false
        if (recipientID != null) {
            if (other.recipientID == null) return false
            if (!recipientID.contentEquals(other.recipientID)) return false
        } else if (other.recipientID != null) return false
        if (timestamp != other.timestamp) return false
        if (!payload.contentEquals(other.payload)) return false
        if (signature != null) {
            if (other.signature == null) return false
            if (!signature.contentEquals(other.signature)) return false
        } else if (other.signature != null) return false
        if (ttl != other.ttl) return false
        if (route != null || other.route != null) {
            val a = route?.map { it.toList() } ?: emptyList()
            val b = other.route?.map { it.toList() } ?: emptyList()
            if (a != b) return false
        }

        return true
    }

    override fun hashCode(): Int {
        var result = version.hashCode()
        result = 31 * result + type.hashCode()
        result = 31 * result + senderID.contentHashCode()
        result = 31 * result + (recipientID?.contentHashCode() ?: 0)
        result = 31 * result + timestamp.hashCode()
        result = 31 * result + payload.contentHashCode()
        result = 31 * result + (signature?.contentHashCode() ?: 0)
        result = 31 * result + ttl.hashCode()
        result = 31 * result + (route?.fold(1) { acc, bytes -> 31 * acc + bytes.contentHashCode() } ?: 0)
        return result
    }
}

/**
 * Binary Protocol implementation - supports v1 and v2, backward compatible
 */
object BinaryProtocol {
    // The payload cap excludes framing. Reuse PacketPayloadLimits' overhead
    // bound (v2 header, IDs, route hops, compressed-size prefix, signature, padding).
    const val MAX_WIRE_FRAME_LENGTH =
        com.bitchat.android.util.AppConstants.Protocol.MAX_PAYLOAD_LENGTH +
            PacketPayloadLimits.MAX_FRAME_OVERHEAD_BYTES
    object Flags {
        const val IS_COMPRESSED: UByte = 0x04u
        const val HAS_ROUTE: UByte = 0x08u
        const val IS_SYNC_REPLY: UByte = 0x10u
    }
    
    private val androidLimits = androidCompatDecodeLimits()

    internal fun toCorePacket(packet: BitchatPacket): CoreBitchatPacket {
        val wire = packet.wirePayload
        val coreWire = if (wire != null && wire.forPayload.contentEquals(packet.payload)) {
            if (wire.compressed) {
                CoreWirePayloadEncoding.Compressed(wire.bytes)
            } else {
                CoreWirePayloadEncoding.Uncompressed
            }
        } else {
            null
        }
        return CoreBitchatPacket(
            version = packet.version,
            packetType = packet.type,
            senderId = packet.senderID,
            recipientId = packet.recipientID,
            timestamp = packet.timestamp,
            payload = packet.payload,
            signature = packet.signature,
            ttl = packet.ttl,
            route = packet.route,
            isRsr = packet.isRsr || packet.isSyncReply,
            wirePayload = coreWire
        )
    }

    fun fromCorePacket(core: CoreBitchatPacket): BitchatPacket {
        val wirePayload = when (val wp = core.wirePayload) {
            is CoreWirePayloadEncoding.Compressed -> WirePayload(
                bytes = wp.bytes,
                compressed = true,
                forPayload = core.payload
            )
            is CoreWirePayloadEncoding.Uncompressed -> WirePayload(
                bytes = core.payload,
                compressed = false,
                forPayload = core.payload
            )
            null -> null
        }
        return BitchatPacket(
            version = core.version,
            type = core.packetType,
            senderID = core.senderId,
            recipientID = core.recipientId,
            timestamp = core.timestamp,
            payload = core.payload,
            signature = core.signature,
            ttl = core.ttl,
            route = core.route,
            isRsr = core.isRsr,
            wirePayload = wirePayload,
            isSyncReply = core.isRsr
        )
    }

    fun encode(packet: BitchatPacket, padding: Boolean = true): ByteArray? {
        return try {
            val maxPayloadLength = com.bitchat.android.util.AppConstants.Protocol.MAX_PAYLOAD_LENGTH
            if (packet.payload.size > maxPayloadLength) {
                Log.w(
                    "BinaryProtocol",
                    "Cannot encode payload ${packet.payload.size} above receiver limit $maxPayloadLength"
                )
                return null
            }
            encodePacket(toCorePacket(packet), padding)
        } catch (e: WireException) {
            Log.w("BinaryProtocol", "Error encoding packet type ${packet.type}: ${e.message}")
            null
        } catch (e: Exception) {
            Log.e("BinaryProtocol", "Error encoding packet type ${packet.type}: ${e.message}")
            null
        }
    }

    fun encodeForSigning(packet: BitchatPacket): ByteArray? {
        return try {
            val maxPayloadLength = com.bitchat.android.util.AppConstants.Protocol.MAX_PAYLOAD_LENGTH
            if (packet.payload.size > maxPayloadLength) return null
            encodePacketForSigning(toCorePacket(packet))
        } catch (e: WireException) {
            Log.w("BinaryProtocol", "Error encoding signing preimage for type ${packet.type}: ${e.message}")
            null
        } catch (e: Exception) {
            Log.e("BinaryProtocol", "Error encoding signing preimage for type ${packet.type}: ${e.message}")
            null
        }
    }

    /**
     * Returns all valid signing preimages (legacy and optimal block sizes) for verifying an
     * inbound Ed25519 signature across BitChat protocol versions.
     */
    fun signingPreimagesForVerification(packet: BitchatPacket): List<ByteArray> {
        return try {
            val maxPayloadLength = com.bitchat.android.util.AppConstants.Protocol.MAX_PAYLOAD_LENGTH
            if (packet.payload.size > maxPayloadLength) return emptyList()
            coreSigningPreimagesForVerification(toCorePacket(packet))
        } catch (e: WireException) {
            Log.w("BinaryProtocol", "Error encoding signing preimages for type ${packet.type}: ${e.message}")
            emptyList()
        } catch (e: Exception) {
            Log.e("BinaryProtocol", "Error encoding signing preimages for type ${packet.type}: ${e.message}")
            emptyList()
        }
    }

    fun decode(data: ByteArray): BitchatPacket? {
        return try {
            val decoded = fromCorePacket(decodePacketWithLimits(data, androidLimits))
            if (decoded.payload.size > PacketPayloadLimits.maxPayloadBytes(decoded.type)) {
                Log.d(
                    "BinaryProtocol",
                    "Rejected wire frame: payload ${decoded.payload.size} exceeds cap for type ${decoded.type}"
                )
                return null
            }
            decoded
        } catch (e: WireException) {
            Log.d("BinaryProtocol", "Rejected wire frame: ${e.message}")
            null
        } catch (e: Exception) {
            Log.e("BinaryProtocol", "Error decoding packet: ${e.message}")
            null
        }
    }
}
