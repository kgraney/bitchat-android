package com.bitchat.android.sync

import com.bitchat.core.gcsBuildFilter
import com.bitchat.core.gcsDecodeToSortedSet
import com.bitchat.core.gcsDeriveP
import java.security.MessageDigest

/**
 * Golomb-Coded Set (GCS) filter implementation for sync backed by shared Rust `bitchat-core`.
 */
object GCSFilter {
    /**
     * Highest Golomb-Rice parameter accepted from the wire.
     */
    const val MAX_P = 32

    data class Params(
        val p: Int,                 // Golomb-Rice parameter (>= 1)
        val m: Long,                // Range M = N * 2^P
        val data: ByteArray,        // Encoded GR bitstream
        val includedCount: Int = 0  // Exact count of input IDs encoded after maxBytes trimming
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Params) return false
            return p == other.p &&
                m == other.m &&
                data.contentEquals(other.data) &&
                includedCount == other.includedCount
        }

        override fun hashCode(): Int {
            var result = p
            result = 31 * result + m.hashCode()
            result = 31 * result + data.contentHashCode()
            result = 31 * result + includedCount
            return result
        }
    }

    // Derive P from target FPR; FPR ~= 1 / 2^P
    fun deriveP(targetFpr: Double): Int = gcsDeriveP(targetFpr).toInt()

    // Rough capacity estimate: expected bits per element ~= P + 2 (quotient unary ~ around 2 bits)
    fun estimateMaxElementsForSize(bytes: Int, p: Int): Int {
        val bits = (bytes * 8).coerceAtLeast(8)
        val per = (p + 2).coerceAtLeast(3)
        return (bits / per).coerceAtLeast(1)
    }

    private val sha256ThreadLocal = ThreadLocal.withInitial { MessageDigest.getInstance("SHA-256") }

    fun buildFilter(
        ids: List<ByteArray>, // 16-byte PacketId bytes
        maxBytes: Int,
        targetFpr: Double
    ): Params {
        val built = gcsBuildFilter(ids, maxBytes.coerceAtLeast(0).toUInt(), targetFpr)
        return Params(
            p = built.p.toInt(),
            m = built.m.toLong(),
            data = built.data,
            includedCount = built.includedCount.toInt()
        )
    }

    fun decodeToSortedSet(p: Int, m: Long, data: ByteArray): LongArray {
        if (p !in 1..MAX_P || m <= 1L || m > 0xFFFF_FFFFL) return LongArray(0)
        val decoded = gcsDecodeToSortedSet(p.toUByte(), m.toUInt(), data)
        return LongArray(decoded.size) { decoded[it].toLong() }
    }

    fun contains(sortedValues: LongArray, candidate: Long): Boolean {
        var lo = 0
        var hi = sortedValues.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val v = sortedValues[mid]
            if (v == candidate) return true
            if (v < candidate) lo = mid + 1 else hi = mid - 1
        }
        return false
    }

    internal fun h64(id16: ByteArray): Long {
        val md = sha256ThreadLocal.get()!!
        md.reset()
        md.update(id16)
        val d = md.digest()
        var x = 0L
        for (i in 0 until 8) {
            x = (x shl 8) or ((d[i].toLong() and 0xFF))
        }
        return x and 0x7fff_ffff_ffff_ffffL // positive
    }
}

