package com.bitchat.android.nostr

import android.util.Log
import com.bitchat.core.NostrEventDeduplicator as CoreNostrEventDeduplicator

/**
 * Efficient LRU-based Nostr event deduplication system backed by `bitchat-core`.
 *
 * Provides thread-safe deduplication of Nostr events based on their event IDs,
 * maintaining an O(1) LRU cache of up to [maxCapacity] entries.
 */
class NostrEventDeduplicator(
    private val maxCapacity: Int = DEFAULT_CAPACITY
) {
    companion object {
        private const val TAG = "NostrDeduplicator"
        private const val DEFAULT_CAPACITY = com.bitchat.android.util.AppConstants.Nostr.DEFAULT_DEDUP_CAPACITY

        @Volatile
        private var INSTANCE: NostrEventDeduplicator? = null

        /**
         * Get the singleton instance of the deduplicator
         */
        fun getInstance(): NostrEventDeduplicator {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: NostrEventDeduplicator().also { INSTANCE = it }
            }
        }
    }

    private val core = CoreNostrEventDeduplicator(maxCapacity.coerceAtLeast(1).toUInt())

    init {
        Log.d(TAG, "Initialized NostrEventDeduplicator with capacity: $maxCapacity")
    }

    /**
     * Check if an event has been seen before and mark it as seen.
     *
     * @param eventId The Nostr event ID to check
     * @return true if the event is a duplicate (already seen), false if it's new
     */
    fun isDuplicate(eventId: String): Boolean = core.isDuplicate(eventId)

    /**
     * Process a Nostr event with deduplication.
     *
     * @param event The Nostr event to process
     * @param processor Function to call if the event is not a duplicate
     * @return true if the event was processed (not a duplicate), false if it was deduplicated
     */
    fun processEvent(event: NostrEvent, processor: (NostrEvent) -> Unit): Boolean {
        return if (!isDuplicate(event.id)) {
            processor(event)
            true
        } else {
            false
        }
    }

    /**
     * Get current statistics about the deduplicator.
     */
    fun getStats(): DeduplicationStats {
        val stats = core.stats()
        return DeduplicationStats(
            capacity = stats.capacity.toInt(),
            currentSize = stats.currentSize.toInt(),
            totalChecks = stats.totalChecks.toLong(),
            duplicateCount = stats.duplicateCount.toLong(),
            evictionCount = stats.evictionCount.toLong(),
            hitRate = stats.hitRate
        )
    }

    /**
     * Clear all cached event IDs (useful for testing or resetting state).
     */
    fun clear() {
        core.clear()
        Log.d(TAG, "Cleared all cached event IDs")
    }

    /**
     * Check if the deduplicator contains a specific event ID.
     */
    fun contains(eventId: String): Boolean = core.contains(eventId)

    /**
     * Get the current size of the cache.
     */
    fun size(): Int = core.size().toInt()
}

/**
 * Statistics about the deduplication system
 */
data class DeduplicationStats(
    val capacity: Int,
    val currentSize: Int,
    val totalChecks: Long,
    val duplicateCount: Long,
    val evictionCount: Long,
    val hitRate: Double
) {
    override fun toString(): String {
        return "DeduplicationStats(capacity=$capacity, size=$currentSize, " +
               "checks=$totalChecks, duplicates=$duplicateCount, evictions=$evictionCount, " +
               "hitRate=${"%.2f".format(hitRate * 100)}%)"
    }
}
