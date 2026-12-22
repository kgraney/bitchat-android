package com.bitchat.android.protocol

import com.bitchat.core.padPkcs7
import com.bitchat.core.signingBlockSize
import com.bitchat.core.unpadPkcs7

/**
 * Privacy-preserving padding utilities backed by shared Rust `bitchat-core`.
 */
object MessagePadding {
    /**
     * Find optimal block size for data using the canonical signing/legacy bucket curve
     * (`256, 512, 1024, 2048` accounting for 16-byte overhead).
     */
    fun optimalBlockSize(dataSize: Int): Int {
        if (dataSize < 0) return dataSize
        return signingBlockSize(dataSize.toULong()).toInt()
    }

    /**
     * Add PKCS#7-style padding to reach [targetSize].
     */
    fun pad(data: ByteArray, targetSize: Int): ByteArray {
        if (targetSize <= data.size) return data
        return padPkcs7(data, targetSize.toULong())
    }

    /**
     * Remove valid PKCS#7 padding from [data], returning [data] unchanged if invalid.
     */
    fun unpad(data: ByteArray): ByteArray {
        if (data.isEmpty()) return data
        val out = unpadPkcs7(data)
        return if (out.size == data.size) data else out
    }
}
