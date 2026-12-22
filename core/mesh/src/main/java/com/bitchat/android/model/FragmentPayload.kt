package com.bitchat.android.model

import com.bitchat.android.util.toHexString
import com.bitchat.core.FragmentPayload as CoreFragmentPayload
import com.bitchat.core.WireException
import com.bitchat.core.decodeFragmentPayload
import com.bitchat.core.encodeFragmentPayload

/**
 * FragmentPayload - 100% iOS-compatible fragment payload structure backed by `bitchat-core`.
 *
 * Layout (13-byte header + chunk data):
 * - 8 bytes: Fragment ID (random bytes)
 * - 2 bytes: Index (big-endian)
 * - 2 bytes: Total count (big-endian)
 * - 1 byte: Original message type
 * - Variable: Fragment data
 */
data class FragmentPayload(
    val fragmentID: ByteArray,      // 8 bytes - random fragment identifier
    val index: Int,                 // Fragment index (0-based)
    val total: Int,                 // Total number of fragments
    val originalType: UByte,        // Original message type before fragmentation
    val data: ByteArray             // Fragment data
) {
    
    companion object {
        const val HEADER_SIZE = 13
        const val FRAGMENT_ID_SIZE = 8
        
        /**
         * Decode fragment payload from binary data via `bitchat-core`.
         */
        fun decode(payloadData: ByteArray): FragmentPayload? {
            return try {
                val decoded = decodeFragmentPayload(payloadData)
                FragmentPayload(
                    fragmentID = decoded.fragmentId,
                    index = decoded.index.toInt(),
                    total = decoded.total.toInt(),
                    originalType = decoded.originalType,
                    data = decoded.data
                )
            } catch (_: WireException) {
                null
            }
        }
        
        /**
         * Generate random fragment ID (8 bytes)
         * Matches iOS implementation: Data((0..<8).map { _ in UInt8.random(in: 0...255) })
         */
        fun generateFragmentID(): ByteArray {
            val fragmentID = ByteArray(FRAGMENT_ID_SIZE)
            kotlin.random.Random.nextBytes(fragmentID)
            return fragmentID
        }
    }
    
    /**
     * Encode fragment payload to binary data via `bitchat-core`.
     */
    fun encode(): ByteArray {
        require(fragmentID.size == FRAGMENT_ID_SIZE) { "Fragment ID must be $FRAGMENT_ID_SIZE bytes" }
        require(index in 0..0xFFFF) { "Fragment index would truncate UInt16: $index" }
        require(total in 1..0xFFFF) { "Fragment total would truncate UInt16: $total" }
        require(index < total) { "Fragment index $index must be below total $total" }
        return encodeFragmentPayload(
            CoreFragmentPayload(
                fragmentId = fragmentID,
                index = index.toUShort(),
                total = total.toUShort(),
                originalType = originalType,
                data = data
            )
        )
    }
    
    /**
     * Get fragment ID as hex string for logging/debugging
     */
    fun getFragmentIDString(): String {
        return fragmentID.toHexString()
    }
    
    /**
     * Validate fragment payload constraints
     */
    fun isValid(): Boolean {
        return fragmentID.size == FRAGMENT_ID_SIZE &&
               index >= 0 &&
               total > 0 &&
               index < total &&
               data.isNotEmpty()
    }
    
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false
        
        other as FragmentPayload
        
        if (!fragmentID.contentEquals(other.fragmentID)) return false
        if (index != other.index) return false
        if (total != other.total) return false
        if (originalType != other.originalType) return false
        if (!data.contentEquals(other.data)) return false
        
        return true
    }
    
    override fun hashCode(): Int {
        var result = fragmentID.contentHashCode()
        result = 31 * result + index
        result = 31 * result + total
        result = 31 * result + originalType.hashCode()
        result = 31 * result + data.contentHashCode()
        return result
    }
    
    override fun toString(): String {
        return "FragmentPayload(fragmentID=${getFragmentIDString()}, index=$index, total=$total, originalType=$originalType, dataSize=${data.size})"
    }
}
