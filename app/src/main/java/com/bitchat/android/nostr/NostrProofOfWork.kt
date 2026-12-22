package com.bitchat.android.nostr

import android.util.Log
import com.bitchat.core.nostrPowCalculateDifficulty
import com.bitchat.core.nostrPowMineEvent
import com.bitchat.core.nostrPowValidateDifficulty
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlin.random.Random

/**
 * Nostr Proof of Work (PoW) implementation following NIP-13, backed by shared Rust `bitchat-core`.
 */
object NostrProofOfWork {

    private const val TAG = "NostrProofOfWork"
    private const val MINE_CHUNK_ITERATIONS = 16_384L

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
     * Mine a Nostr event to achieve the target difficulty in native Rust chunks so
     * coroutine cancellation remains responsive.
     */
    suspend fun mineEvent(
        event: NostrEvent,
        targetDifficulty: Int,
        maxIterations: Int = 1_000_000
    ): NostrEvent? = withContext(Dispatchers.Default) {
        if (targetDifficulty <= 0) return@withContext event
        if (event.kind < 0 || maxIterations <= 0) return@withContext null

        Log.d(TAG, "Starting PoW mining for difficulty $targetDifficulty...")
        val startTime = System.currentTimeMillis()

        var nonce = Random.nextLong(0, 1_000_000).toULong()
        var remaining = maxIterations.toLong()
        val updatedCreatedAt = (System.currentTimeMillis() / 1000).toInt()
        val baseCore = event.copy(createdAt = updatedCreatedAt).toCoreEvent()

        while (remaining > 0L) {
            ensureActive()
            val batch = minOf(remaining, MINE_CHUNK_ITERATIONS).toULong()
            val mined = nostrPowMineEvent(
                event = baseCore,
                targetDifficulty = targetDifficulty.toUInt(),
                startNonce = nonce,
                maxIterations = batch
            )
            if (mined != null) {
                val timeElapsed = System.currentTimeMillis() - startTime
                Log.i(TAG, "✅ PoW mining successful! Difficulty: ${calculateDifficulty(mined.id)}, time: ${timeElapsed}ms")
                return@withContext event.copy(
                    id = mined.id,
                    createdAt = mined.createdAt.toInt(),
                    tags = mined.tags
                )
            }
            nonce += batch
            remaining -= batch.toLong()
        }

        val timeElapsed = System.currentTimeMillis() - startTime
        Log.w(TAG, "❌ PoW mining failed after $maxIterations iterations (${timeElapsed}ms)")
        return@withContext null
    }
    
    /**
     * Add or update the nonce tag in an event
     * @param event The original event
     * @param nonce The nonce value
     * @param targetDifficulty The target difficulty being attempted
     * @return A new event with the nonce tag added/updated
     */
    private fun addNonceTag(event: NostrEvent, nonce: String, targetDifficulty: Int): NostrEvent {
        val newTags = event.tags.toMutableList()
        
        // Remove existing nonce tag if present
        newTags.removeAll { tag -> tag.isNotEmpty() && tag[0] == "nonce" }
        
        // Add new nonce tag with format: ["nonce", nonce_value, target_difficulty]
        newTags.add(listOf("nonce", nonce, targetDifficulty.toString()))
        
        // Update created_at as recommended by NIP-13
        val updatedCreatedAt = (System.currentTimeMillis() / 1000).toInt()
        
        return event.copy(
            tags = newTags,
            createdAt = updatedCreatedAt
        )
    }
    
    /**
     * Get the committed difficulty from an event's nonce tag
     * @param event The event to check
     * @return The committed difficulty, or null if not present
     */
    private fun getCommittedDifficulty(event: NostrEvent): Int? {
        val nonceTag = event.tags.find { tag -> 
            tag.isNotEmpty() && tag[0] == "nonce" && tag.size >= 3 
        }
        
        return nonceTag?.get(2)?.toIntOrNull()
    }
    
    /**
     * Check if an event has a nonce tag (indicating it was mined)
     * @param event The event to check
     * @return true if the event has a nonce tag
     */
    fun hasNonce(event: NostrEvent): Boolean {
        return event.tags.any { tag -> tag.isNotEmpty() && tag[0] == "nonce" }
    }
    
    /**
     * Get the nonce value from an event
     * @param event The event to check
     * @return The nonce value, or null if not present
     */
    fun getNonce(event: NostrEvent): String? {
        val nonceTag = event.tags.find { tag -> 
            tag.isNotEmpty() && tag[0] == "nonce" && tag.size >= 2 
        }
        
        return nonceTag?.get(1)
    }
    
    /**
     * Estimate the computational work required for a given difficulty
     * @param difficulty The target difficulty
     * @return Estimated number of hash operations required
     */
    fun estimateWork(difficulty: Int): Long {
        return if (difficulty <= 0) 1L else 1L shl difficulty
    }
    
    /**
     * Get a human-readable description of the estimated mining time
     * @param difficulty The target difficulty
     * @param hashesPerSecond Estimated hashes per second (default: 100,000)
     * @return Human-readable time estimate, or null when it is under a second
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
