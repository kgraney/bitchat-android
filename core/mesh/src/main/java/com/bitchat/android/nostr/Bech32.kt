package com.bitchat.android.nostr

import com.bitchat.core.NostrException
import com.bitchat.core.nostrBech32Decode
import com.bitchat.core.nostrBech32Encode

/**
 * Strict BIP-173 Bech32 encoding/decoding for Nostr (`npub`/`nsec`) backed by shared Rust `bitchat-core`.
 */
object Bech32 {
    /**
     * Encode data with HRP (Human Readable Part).
     */
    fun encode(hrp: String, data: ByteArray): String {
        return try {
            nostrBech32Encode(hrp, data)
        } catch (e: NostrException) {
            throw IllegalArgumentException(e.message ?: "Invalid Bech32 input", e)
        }
    }

    /**
     * Decode bech32 string. Returns `(hrp, data)` pair.
     */
    fun decode(bech32String: String): Pair<String, ByteArray> {
        return try {
            val decoded = nostrBech32Decode(bech32String)
            Pair(decoded.hrp, decoded.data)
        } catch (e: NostrException) {
            throw IllegalArgumentException(e.message ?: "Invalid Bech32 string", e)
        }
    }
}
