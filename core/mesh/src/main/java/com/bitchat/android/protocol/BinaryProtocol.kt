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
import java.nio.ByteBuffer
import java.nio.ByteOrder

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
    GROUP_MESSAGE(0x25u), // Opaque private-group ciphertext broadcast
    NOSTR_CARRIER(0x28u), // Signed Nostr event ferried across mesh for gateway/bridge
    VOICE_FRAME(0x29u); // Ephemeral live push-to-talk frame; never added to gossip sync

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
            0x25u.toUByte() -> GROUP_MESSAGE
            0x28u.toUByte() -> NOSTR_CARRIER
            0x29u.toUByte() -> VOICE_FRAME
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
 * - Flags: 1 byte (bit 0: hasRecipient, bit 1: hasSignature, bit 2: isCompressed)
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
    @IgnoredOnParcel val wirePayload: WirePayload? = null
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
        if (isRsr != other.isRsr) return false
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
        result = 31 * result + isRsr.hashCode()
        result = 31 * result + (route?.fold(1) { acc, bytes -> 31 * acc + bytes.contentHashCode() } ?: 0)
        return result
    }
}

/**
 * Binary Protocol implementation - supports v1 and v2, backward compatible
 */
object BinaryProtocol {
    private const val HEADER_SIZE_V1 = 14
    private const val HEADER_SIZE_V2 = 16
    private const val SENDER_ID_SIZE = 8
    private const val RECIPIENT_ID_SIZE = 8
    private const val SIGNATURE_SIZE = 64

    // The payload cap excludes framing. Reuse PacketPayloadLimits' overhead
    // bound (v2 header, IDs, route hops, compressed-size prefix, signature, padding).
    const val MAX_WIRE_FRAME_LENGTH =
        com.bitchat.android.util.AppConstants.Protocol.MAX_PAYLOAD_LENGTH +
            PacketPayloadLimits.MAX_FRAME_OVERHEAD_BYTES
    object Flags {
        const val HAS_RECIPIENT: UByte = 0x01u
        const val HAS_SIGNATURE: UByte = 0x02u
        const val IS_COMPRESSED: UByte = 0x04u
        const val HAS_ROUTE: UByte = 0x08u
        const val IS_RSR: UByte = 0x10u
    }

    private fun getHeaderSize(version: UByte): Int {
        return when (version) {
            1u.toUByte() -> HEADER_SIZE_V1
            else -> HEADER_SIZE_V2  // v2+ will use 4-byte payload length
        }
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
            isRsr = packet.isRsr,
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
            wirePayload = wirePayload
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
            fromCorePacket(decodePacketWithLimits(data, androidLimits))
        } catch (e: WireException) {
            Log.d("BinaryProtocol", "Rejected wire frame: ${e.message}")
            null
        } catch (e: Exception) {
            Log.e("BinaryProtocol", "Error decoding packet: ${e.message}")
            null
        }
    }

    /** Test seam used to prove rejected expansion sizes never reach inflation. */
    fun decodeForTesting(
        data: ByteArray,
        decompress: (ByteArray, Int) -> ByteArray?
    ): BitchatPacket? = decode(data, decompress)

    private fun decode(
        data: ByteArray,
        decompress: (ByteArray, Int) -> ByteArray?
    ): BitchatPacket? {
        // Try decode as-is first (robust when padding wasn't applied) - iOS fix
        decodeCore(data, decompress)?.let { return it }
        
        // If that fails, try after removing padding
        val unpadded = MessagePadding.unpad(data)
        if (unpadded === data) return null // No padding was removed, already failed
        
        return decodeCore(unpadded, decompress)
    }
    
    /**
     * Core decoding implementation used by decode() with and without padding removal - iOS fix
     */
    private fun decodeCore(
        raw: ByteArray,
        decompress: (ByteArray, Int) -> ByteArray?
    ): BitchatPacket? {
        try {
            if (raw.size < HEADER_SIZE_V1 + SENDER_ID_SIZE) return null

            val buffer = ByteBuffer.wrap(raw).apply { order(ByteOrder.BIG_ENDIAN) }

            // Header
            val version = buffer.get().toUByte()
            if (version.toUInt() != 1u && version.toUInt() != 2u) return null  // Support v1 and v2

            val headerSize = getHeaderSize(version)

            val type = buffer.get().toUByte()
            val ttl = buffer.get().toUByte()

            // Timestamp
            val timestamp = buffer.getLong().toULong()

            // Flags
            val flags = buffer.get().toUByte()
            val hasRecipient = (flags and Flags.HAS_RECIPIENT) != 0u.toUByte()
            val hasSignature = (flags and Flags.HAS_SIGNATURE) != 0u.toUByte()
            val isCompressed = (flags and Flags.IS_COMPRESSED) != 0u.toUByte()
            // HAS_ROUTE is only valid for v2+ packets; ignore the flag for v1
            val hasRoute = (version >= 2u.toUByte()) && (flags and Flags.HAS_ROUTE) != 0u.toUByte()
            val isRsr = (flags and Flags.IS_RSR) != 0u.toUByte()

            // Payload length - version-dependent (2 or 4 bytes)
            val payloadLength = if (version >= 2u.toUByte()) {
                buffer.getInt().toUInt()  // 4 bytes for v2+
            } else {
                buffer.getShort().toUShort().toUInt()  // 2 bytes for v1, convert to UInt
            }

            if (payloadLength > com.bitchat.android.util.AppConstants.Protocol.MAX_PAYLOAD_LENGTH.toUInt()) {
                Log.w("BinaryProtocol", "Payload length ${payloadLength} exceeds maximum allowed (${com.bitchat.android.util.AppConstants.Protocol.MAX_PAYLOAD_LENGTH})")
                return null
            }

            // Per-type ceiling on the decoded payload, compressed or not, checked
            // before any allocation: see PacketPayloadLimits for why one
            // frame-wide cap is not enough.
            val maxPayloadSize = PacketPayloadLimits.maxPayloadBytes(type)

            var expectedSize = headerSize + SENDER_ID_SIZE + payloadLength.toInt()
            if (hasRecipient) expectedSize += RECIPIENT_ID_SIZE
            var routeCount = 0
            if (hasRoute) {
                // Peek count (1 byte) without consuming buffer for now
                // The buffer is currently positioned at the start of SenderID (after fixed header)
                // We must skip SenderID and RecipientID (if present) to find the route count
                val currentPos = buffer.position()
                var routeOffset = currentPos + SENDER_ID_SIZE
                if (hasRecipient) {
                    routeOffset += RECIPIENT_ID_SIZE
                }

                if (raw.size >= routeOffset + 1) {
                    routeCount = raw[routeOffset].toUByte().toInt()
                }
                expectedSize += 1 + (routeCount * SENDER_ID_SIZE)
            }
            if (hasSignature) expectedSize += SIGNATURE_SIZE

            if (raw.size < expectedSize) return null
            
            // SenderID
            val senderID = ByteArray(SENDER_ID_SIZE)
            buffer.get(senderID)
            
            // RecipientID
            val recipientID = if (hasRecipient) {
                val recipientBytes = ByteArray(RECIPIENT_ID_SIZE)
                buffer.get(recipientBytes)
                recipientBytes
            } else null
            
            // Route (optional)
            val route: List<ByteArray>? = if (hasRoute) {
                val count = buffer.get().toUByte().toInt()
                if (count == 0) {
                    null // Treat empty route list as null to enforce canonical representation
                } else {
                    val hops = mutableListOf<ByteArray>()
                    repeat(count) {
                        val hop = ByteArray(SENDER_ID_SIZE)
                        buffer.get(hop)
                        hops.add(hop)
                    }
                    hops
                }
            } else null

            // Payload
            // Kept so the packet can be re-encoded byte-identically (see WirePayload).
            var receivedCompressed: ByteArray? = null
            val payload = if (isCompressed) {
                val lengthFieldBytes = if (version >= 2u.toUByte()) 4 else 2
                if (payloadLength.toInt() < lengthFieldBytes) return null
                
                val originalSize = if (version >= 2u.toUByte()) {
                    buffer.getInt()
                } else {
                    buffer.getShort().toUShort().toInt()
                }

                if (originalSize <= 0 || originalSize > maxPayloadSize) {
                    Log.w(
                        "BinaryProtocol",
                        "Expanded payload size $originalSize for type $type is outside the allowed range 1..$maxPayloadSize"
                    )
                    return null
                }
                
                // Compressed payload
                val compressedSize = payloadLength.toInt() - lengthFieldBytes
                if (compressedSize == 0) {
                    Log.w("BinaryProtocol", "Compressed payload has no deflate bytes")
                    return null
                }
                // Security check: Compression bomb protection
                val maxDeflateRatio = PacketPayloadLimits.maxDeflateRatio(type)
                if (originalSize.toLong() > compressedSize.toLong() * maxDeflateRatio) {
                    Log.w(
                        "BinaryProtocol",
                        "🚫 Impossible compression ratio for type $type: " +
                            "$originalSize bytes from $compressedSize (max ${maxDeflateRatio}x)"
                    )
                    return null
                }
                
                // Reserve the compressed copy plus expanded output before either allocation.
                // Small packets share the memory pool; packets wait only while its budget is full.
                val resourceBytes = compressedSize.toLong() + originalSize.toLong()
                val expandedPayload = CompressionUtil.withDecompressionResources(resourceBytes) {
                    val compressedPayload = ByteArray(compressedSize)
                    buffer.get(compressedPayload)
                    // Captured here so the allocation stays inside the reservation.
                    receivedCompressed = compressedPayload
                    decompress(compressedPayload, originalSize)
                } ?: return null
                if (expandedPayload.size != originalSize) {
                    Log.w(
                        "BinaryProtocol",
                        "Expanded payload size ${expandedPayload.size} did not match declared size $originalSize"
                    )
                    return null
                }
                expandedPayload
            } else {
                // Uncompressed payloads get the same ceiling, or a large frame
                // could arrive as small compressed fragments and be reassembled.
                if (payloadLength > maxPayloadSize.toUInt()) {
                    Log.w("BinaryProtocol", "Payload for type $type is $payloadLength bytes (cap $maxPayloadSize)")
                    return null
                }
                val payloadBytes = ByteArray(payloadLength.toInt())
                buffer.get(payloadBytes)
                payloadBytes
            }
            
            // Signature
            val signature = if (hasSignature) {
                val signatureBytes = ByteArray(SIGNATURE_SIZE)
                buffer.get(signatureBytes)
                signatureBytes
            } else null
            
            return BitchatPacket(
                version = version,
                type = type,
                senderID = senderID,
                recipientID = recipientID,
                timestamp = timestamp,
                payload = payload,
                signature = signature,
                ttl = ttl,
                route = route,
                isRsr = isRsr,
                wirePayload = WirePayload(
                    bytes = receivedCompressed ?: payload,
                    compressed = receivedCompressed != null,
                    forPayload = payload
                )
            )
            
        } catch (e: Exception) {
            Log.e("BinaryProtocol", "Error decoding packet: ${e.message}")
            return null
        }
    }
}
