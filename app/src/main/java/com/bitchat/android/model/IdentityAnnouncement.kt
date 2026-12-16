package com.bitchat.android.model

import android.os.Parcelable
import kotlinx.parcelize.Parcelize

/**
 * Identity announcement structure with TLV encoding
 * Compatible with iOS AnnouncementPacket TLV format
 */
@Parcelize
data class IdentityAnnouncement(
    val nickname: String,
    val noisePublicKey: ByteArray,    // Noise static public key (Curve25519.KeyAgreement)
    val signingPublicKey: ByteArray,  // Ed25519 public key for signing
    val capabilities: PeerCapabilities? = null,
    val unknownTLVs: List<UnknownAnnouncementTLV> = emptyList(),
    val directNeighbors: List<ByteArray>? = null, // Optional 8-byte peer IDs (TLV 0x04)
    val bridgeGeohash: String? = null             // Optional bridge cell <= 12B UTF-8 (TLV 0x06)
) : Parcelable {

    /**
     * TLV types matching iOS implementation
     */
    private enum class TLVType(val value: UByte) {
        NICKNAME(0x01u),
        NOISE_PUBLIC_KEY(0x02u),
        SIGNING_PUBLIC_KEY(0x03u),  // Ed25519 signing public key
        DIRECT_NEIGHBORS(0x04u),
        CAPABILITIES(0x05u),
        BRIDGE_GEOHASH(0x06u);
        
        companion object {
            fun fromValue(value: UByte): TLVType? {
                return values().find { it.value == value }
            }
        }
    }

    /**
     * Encode to TLV binary data matching iOS implementation
     */
    fun encode(): ByteArray? {
        val nicknameData = nickname.toByteArray(Charsets.UTF_8)
        
        // Check size limits
        if (nicknameData.size > 255 || noisePublicKey.size > 255 || signingPublicKey.size > 255 ||
            unknownTLVs.any { it.value.size > 255 }) {
            return null
        }
        
        val result = mutableListOf<Byte>()
        
        // TLV for nickname
        result.add(TLVType.NICKNAME.value.toByte())
        result.add(nicknameData.size.toByte())
        result.addAll(nicknameData.toList())
        
        // TLV for noise public key
        result.add(TLVType.NOISE_PUBLIC_KEY.value.toByte())
        result.add(noisePublicKey.size.toByte())
        result.addAll(noisePublicKey.toList())
        
        // TLV for signing public key
        result.add(TLVType.SIGNING_PUBLIC_KEY.value.toByte())
        result.add(signingPublicKey.size.toByte())
        result.addAll(signingPublicKey.toList())

        // TLV for direct neighbors (optional, TLV 0x04 before 0x05/0x06 to match iOS canonical order)
        directNeighbors?.takeIf { it.isNotEmpty() }?.let { neighbors ->
            val capped = neighbors.take(10)
            val totalBytes = capped.sumOf { it.size }
            if (totalBytes in 1..255 && totalBytes % 8 == 0) {
                result.add(TLVType.DIRECT_NEIGHBORS.value.toByte())
                result.add(totalBytes.toByte())
                capped.forEach { result.addAll(it.toList()) }
            }
        }

        // Optional little-endian feature bitfield. Old clients skip this TLV.
        capabilities?.encoded()?.let { capabilityBytes ->
            if (capabilityBytes.size > 255) return null
            result.add(TLVType.CAPABILITIES.value.toByte())
            result.add(capabilityBytes.size.toByte())
            result.addAll(capabilityBytes.toList())
        }

        // Optional bridge rendezvous geohash cell (TLV 0x06, <= 12 bytes UTF-8)
        bridgeGeohash?.toByteArray(Charsets.UTF_8)?.takeIf { it.isNotEmpty() && it.size <= 12 }?.let { cellBytes ->
            result.add(TLVType.BRIDGE_GEOHASH.value.toByte())
            result.add(cellBytes.size.toByte())
            result.addAll(cellBytes.toList())
        }

        // Preserve extensions this build does not understand.
        unknownTLVs.forEach { tlv ->
            result.add(tlv.type.toByte())
            result.add(tlv.value.size.toByte())
            result.addAll(tlv.value.toList())
        }
        
        return result.toByteArray()
    }
    
    companion object {
        /**
         * Decode from TLV binary data matching iOS implementation
         */
        fun decode(data: ByteArray): IdentityAnnouncement? {
            // Create defensive copy
            val dataCopy = data.copyOf()
            
            var offset = 0
            var nickname: String? = null
            var noisePublicKey: ByteArray? = null
            var signingPublicKey: ByteArray? = null
            var capabilities: PeerCapabilities? = null
            var directNeighbors: List<ByteArray>? = null
            var bridgeGeohash: String? = null
            val unknownTLVs = mutableListOf<UnknownAnnouncementTLV>()
            
            while (offset + 2 <= dataCopy.size) {
                // Read TLV type
                val typeValue = dataCopy[offset].toUByte()
                val type = TLVType.fromValue(typeValue)
                offset += 1
                
                // Read TLV length
                val length = dataCopy[offset].toUByte().toInt()
                offset += 1
                
                // Check bounds
                if (offset + length > dataCopy.size) return null
                
                // Read TLV value
                val value = dataCopy.sliceArray(offset until offset + length)
                offset += length
                
                // Process known TLV types, skip unknown ones for forward compatibility
                when (type) {
                    TLVType.NICKNAME -> {
                        nickname = String(value, Charsets.UTF_8)
                    }
                    TLVType.NOISE_PUBLIC_KEY -> {
                        noisePublicKey = value
                    }
                    TLVType.SIGNING_PUBLIC_KEY -> {
                        signingPublicKey = value
                    }
                    TLVType.DIRECT_NEIGHBORS -> {
                        if (value.isNotEmpty() && value.size % 8 == 0) {
                            val hops = mutableListOf<ByteArray>()
                            var pos = 0
                            while (pos + 8 <= value.size) {
                                hops += value.copyOfRange(pos, pos + 8)
                                pos += 8
                            }
                            directNeighbors = hops
                        }
                    }
                    TLVType.CAPABILITIES -> {
                        capabilities = PeerCapabilities.decode(value)
                    }
                    TLVType.BRIDGE_GEOHASH -> {
                        if (value.size <= 12) {
                            bridgeGeohash = String(value, Charsets.UTF_8)
                        }
                    }
                    null -> {
                        // Retain unknown extensions so callers can forward or
                        // re-encode the announcement without erasing them.
                        unknownTLVs += UnknownAnnouncementTLV(typeValue.toInt(), value)
                    }
                }
            }
            
            // All three fields are required
            return if (nickname != null && noisePublicKey != null && signingPublicKey != null) {
                IdentityAnnouncement(
                    nickname = nickname,
                    noisePublicKey = noisePublicKey,
                    signingPublicKey = signingPublicKey,
                    capabilities = capabilities,
                    unknownTLVs = unknownTLVs,
                    directNeighbors = directNeighbors,
                    bridgeGeohash = bridgeGeohash
                )
            } else {
                null
            }
        }

        /** Construct the announcement emitted by this Android build. */
        fun forLocalPeer(
            nickname: String,
            noisePublicKey: ByteArray,
            signingPublicKey: ByteArray
        ): IdentityAnnouncement = IdentityAnnouncement(
            nickname = nickname,
            noisePublicKey = noisePublicKey,
            signingPublicKey = signingPublicKey,
            capabilities = PeerCapabilities.LOCAL_SUPPORTED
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
        if (directNeighbors?.map { it.toList() } != other.directNeighbors?.map { it.toList() }) return false
        if (bridgeGeohash != other.bridgeGeohash) return false
        
        return true
    }
    
    override fun hashCode(): Int {
        var result = nickname.hashCode()
        result = 31 * result + noisePublicKey.contentHashCode()
        result = 31 * result + signingPublicKey.contentHashCode()
        result = 31 * result + (capabilities?.hashCode() ?: 0)
        result = 31 * result + unknownTLVs.hashCode()
        result = 31 * result + (directNeighbors?.fold(1) { acc, b -> 31 * acc + b.contentHashCode() } ?: 0)
        result = 31 * result + (bridgeGeohash?.hashCode() ?: 0)
        return result
    }
    
    override fun toString(): String {
        return "IdentityAnnouncement(nickname='$nickname', noisePublicKey=${noisePublicKey.joinToString("") { "%02x".format(it) }.take(16)}..., signingPublicKey=${signingPublicKey.joinToString("") { "%02x".format(it) }.take(16)}..., capabilities=${capabilities?.rawValue})"
    }
}
