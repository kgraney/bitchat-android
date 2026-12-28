package com.bitchat.android.nostr

import com.bitchat.core.nostrPowCalculateDifficulty
import com.bitchat.core.nostrPowValidateDifficulty

/**
 * Nostr Proof of Work (PoW) helpers following NIP-13, backed by shared Rust `bitchat-core`.
 */
object NostrProofOfWork {

    /**
     * Calculate the difficulty (number of leading zero bits) of an event ID via `bitchat-core`.
     */
    fun calculateDifficulty(eventIdHex: String): Int =
        nostrPowCalculateDifficulty(eventIdHex).toInt()

    /**
     * Validate that an event meets the minimum difficulty requirement via `bitchat-core`.
     */
    fun validateDifficulty(event: NostrEvent, minimumDifficulty: Int): Boolean {
        if (minimumDifficulty <= 0) return true
        if (event.kind < 0) return false
        return nostrPowValidateDifficulty(event.toCoreEvent(), minimumDifficulty.toUInt())
    }

    /**
     * Check if an event has a nonce tag (indicating it was mined).
     */
    fun hasNonce(event: NostrEvent): Boolean {
        return event.tags.any { tag -> tag.isNotEmpty() && tag[0] == "nonce" }
    }

    /**
     * Estimate the computational work required for a given difficulty.
     */
    fun estimateWork(difficulty: Int): Long {
        return if (difficulty <= 0) 1L else 1L shl difficulty
    }

    /**
     * Get a human-readable description of the estimated mining time.
     */
    fun estimateMiningTime(difficulty: Int, hashesPerSecond: Int = 100_000): String? {
        val estimatedHashes = estimateWork(difficulty)
        val estimatedSeconds = estimatedHashes / hashesPerSecond

        return when {
            estimatedSeconds < 1 -> null
            estimatedSeconds < 60 -> "${estimatedSeconds}s"
            estimatedSeconds < 3600 -> "${estimatedSeconds / 60}m ${estimatedSeconds % 60}s"
            estimatedSeconds < 86400 -> "${estimatedSeconds / 3600}h ${(estimatedSeconds % 3600) / 60}m"
            else -> "${estimatedSeconds / 86400}d ${(estimatedSeconds % 86400) / 3600}h"
        }
    }
}
