package com.bitchat.android.model

import android.os.Parcelable
import com.bitchat.android.mesh.MeshPacketUtils
import com.bitchat.android.util.toHexString
import com.bitchat.core.AnnouncementPacket as CoreAnnouncementPacket
import com.bitchat.core.UnknownTlv as CoreUnknownTlv
import com.bitchat.core.WireException
import com.bitchat.core.decodeAnnouncement
import com.bitchat.core.encodeAnnouncement
import kotlinx.parcelize.Parcelize

/**
 * Identity announcement structure with TLV encoding backed by shared Rust `bitchat-core`.
 * Compatible with iOS AnnouncementPacket TLV format, including TLV `0x04` (`directNeighbors`).
 */
@Parcelize
data class IdentityAnnouncement(
    val nickname: String,
    val noisePublicKey: ByteArray,    // Noise static public key (Curve25519.KeyAgreement)
    val signingPublicKey: ByteArray,  // Ed25519 public key for signing
    val capabilities: PeerCapabilities? = null,
    val unknownTLVs: List<UnknownAnnouncementTLV> = emptyList(),
    val bridgeGeohash: String? = null,
    val directNeighbors: List<String>? = null
) : Parcelable {

    /**
     * Encode to TLV binary data matching iOS implementation via `bitchat-core`.
     */
    fun encode(): ByteArray? {
        return try {
            val encodedNeighbors = directNeighbors
                ?.distinctBy { it.lowercase() }
                ?.take(MAX_DIRECT_NEIGHBORS)
                ?.map { id ->
                    val raw = MeshPacketUtils.hexStringToByteArray(id)
                    if (raw.size == 8) raw else raw.copyOf(8)
                }
                ?.takeIf { it.isNotEmpty() }
            encodeAnnouncement(
                CoreAnnouncementPacket(
                    nickname = nickname,
                    noisePublicKey = noisePublicKey,
                    signingPublicKey = signingPublicKey,
                    directNeighbors = encodedNeighbors,
                    capabilitiesRaw = capabilities?.rawValue?.toULong(),
                    bridgeGeohash = bridgeGeohash,
                    unknownTlvs = unknownTLVs.map { CoreUnknownTlv(it.type.toUByte(), it.value) }
                )
            )
        } catch (_: WireException) {
            null
        }
    }

    companion object {
        private const val MAX_DIRECT_NEIGHBORS = 10

        /**
         * Decode from TLV binary data matching iOS implementation via `bitchat-core`.
         */
        fun decode(data: ByteArray): IdentityAnnouncement? {
            val decoded = try {
                decodeAnnouncement(data)
            } catch (_: WireException) {
                return null
            }
            return fromCore(decoded)
        }

        internal fun fromCore(decoded: CoreAnnouncementPacket): IdentityAnnouncement {
            val unknownTLVs = ArrayList<UnknownAnnouncementTLV>(decoded.unknownTlvs.size)
            for (tlv in decoded.unknownTlvs) {
                unknownTLVs += UnknownAnnouncementTLV(tlv.tag.toInt() and 0xFF, tlv.value)
            }

            return IdentityAnnouncement(
                nickname = decoded.nickname,
                noisePublicKey = decoded.noisePublicKey,
                signingPublicKey = decoded.signingPublicKey,
                capabilities = decoded.capabilitiesRaw?.let { PeerCapabilities(it.toLong()) },
                unknownTLVs = unknownTLVs,
                bridgeGeohash = decoded.bridgeGeohash?.takeIf { it.isNotEmpty() },
                directNeighbors = decoded.directNeighbors?.map { it.toHexString() }
            )
        }

        /** Construct the announcement emitted by this Android build. */
        fun forLocalPeer(
            nickname: String,
            noisePublicKey: ByteArray,
            signingPublicKey: ByteArray,
            capabilities: PeerCapabilities = PeerCapabilities.LOCAL_SUPPORTED,
            bridgeGeohash: String? = null,
            directNeighbors: List<String>? = null
        ): IdentityAnnouncement = IdentityAnnouncement(
            nickname = nickname,
            noisePublicKey = noisePublicKey,
            signingPublicKey = signingPublicKey,
            capabilities = capabilities,
            bridgeGeohash = bridgeGeohash,
            directNeighbors = directNeighbors
        )
    }

    // Override equals and hashCode since we use ByteArray
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as IdentityAnnouncement

        if (nickname != other.nickname) return false
        if (!noisePublicKey.contentEquals(other.noisePublicKey)) return false
        if (!signingPublicKey.contentEquals(other.signingPublicKey)) return false
        if (capabilities != other.capabilities) return false
        if (unknownTLVs != other.unknownTLVs) return false
        if (bridgeGeohash != other.bridgeGeohash) return false
        if (directNeighbors != other.directNeighbors) return false

        return true
    }

    override fun hashCode(): Int {
        var result = nickname.hashCode()
        result = 31 * result + noisePublicKey.contentHashCode()
        result = 31 * result + signingPublicKey.contentHashCode()
        result = 31 * result + (capabilities?.hashCode() ?: 0)
        result = 31 * result + unknownTLVs.hashCode()
        result = 31 * result + (bridgeGeohash?.hashCode() ?: 0)
        result = 31 * result + (directNeighbors?.hashCode() ?: 0)
        return result
    }

    override fun toString(): String {
        return "IdentityAnnouncement(nickname='$nickname', noisePublicKey=${noisePublicKey.joinToString("") { "%02x".format(it) }.take(16)}..., signingPublicKey=${signingPublicKey.joinToString("") { "%02x".format(it) }.take(16)}..., capabilities=${capabilities?.rawValue}, bridgeGeohash=$bridgeGeohash, directNeighbors=${directNeighbors?.size})"
    }
}
