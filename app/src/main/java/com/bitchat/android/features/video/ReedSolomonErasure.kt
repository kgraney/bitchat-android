package com.bitchat.android.features.video

import com.bitchat.core.RsParitySlotFfi
import com.bitchat.core.WireException
import com.bitchat.core.rsCauchyCoefficient
import com.bitchat.core.rsEncode
import com.bitchat.core.rsGf256Inverse
import com.bitchat.core.rsGf256Multiply
import com.bitchat.core.rsReconstruct

/**
 * Systematic Reed-Solomon erasure code over GF(2^8) with a Cauchy generator, delegated to
 * `bitchat-core`. Field polynomial: x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
 */
object ReedSolomonErasure {
    fun multiply(a: Int, b: Int): Int =
        rsGf256Multiply((a and 0xFF).toUByte(), (b and 0xFF).toUByte()).toInt()

    fun inverse(a: Int): Int {
        require(a in 1..0xFF) { "zero has no inverse" }
        return rsGf256Inverse(a.toUByte())!!.toInt()
    }

    fun coefficient(sourceCount: Int, parityRow: Int, sourceIndex: Int): Int {
        require(sourceCount >= 0 && parityRow >= 0 && sourceIndex >= 0)
        return rsCauchyCoefficient(sourceCount.toUInt(), parityRow.toUInt(), sourceIndex.toUInt())
            ?.toInt()
            ?: throw IllegalArgumentException("invalid Cauchy RS coefficient coordinates")
    }

    /** Returns `parityCount` symbols, each as long as the (equal-length) [sources]. */
    fun encode(sources: List<ByteArray>, parityCount: Int): List<ByteArray> {
        require(sources.isNotEmpty() && parityCount > 0)
        return try {
            rsEncode(sources, parityCount.toUInt())
        } catch (e: WireException) {
            throw IllegalArgumentException(e.message, e)
        }
    }

    /**
     * Rebuilds missing source symbols via `bitchat-core`.
     *
     * [sources] holds the `k` source slots (null where lost) and [parities] maps a parity row
     * to its symbol. Returns the completed source list, or null when fewer than `k` symbols
     * are available.
     */
    fun reconstruct(sources: List<ByteArray?>, parities: Map<Int, ByteArray>): List<ByteArray>? {
        if (parities.keys.any { it < 0 }) return null
        val slots = parities.entries.map { (row, bytes) -> RsParitySlotFfi(row.toUInt(), bytes) }
        return rsReconstruct(sources, slots)
    }
}
