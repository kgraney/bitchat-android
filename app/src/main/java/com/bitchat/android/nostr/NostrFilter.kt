package com.bitchat.android.nostr

import com.bitchat.core.NostrFilterRecord
import com.bitchat.core.NostrFilterTagEntry
import com.bitchat.core.nostrFilterMatches
import com.bitchat.core.nostrFilterToJson

/**
 * Nostr event filter for subscriptions
 * Compatible with iOS implementation
 */
data class NostrFilter(
    val ids: List<String>? = null,
    val authors: List<String>? = null,
    val kinds: List<Int>? = null,
    val since: Int? = null,
    val until: Int? = null,
    val limit: Int? = null,
    private val tagFilters: Map<String, List<String>>? = null
) {

    companion object {
        /** Create filter for NIP-17 gift wraps. */
        fun giftWrapsFor(pubkey: String, since: Long? = null): NostrFilter {
            // Each delivered+read DM is typically three gift wraps (message, delivery
            // ack, read receipt). A limit of 100 therefore covers only ~33 messages
            // inside the lookback, and NIP-01 returns the newest-by-created_at which
            // is randomized — so loss is permanent. Match the geohash fetch budget.
            return NostrFilter(
                kinds = listOf(NostrKind.GIFT_WRAP),
                since = since?.let { (it / 1000).toInt() },
                tagFilters = mapOf("p" to listOf(pubkey)),
                limit = 1000
            )
        }

        /**
         * Create filter for geohash-scoped chat messages only (kind 20000).
         * Low-volume; kept subscribed in the background so messages keep arriving.
         */
        fun geohashMessages(geohash: String, since: Long? = null, limit: Int = 1000): NostrFilter {
            return NostrFilter(
                kinds = listOf(NostrKind.EPHEMERAL_EVENT),
                since = since?.let { (it / 1000).toInt() },
                tagFilters = mapOf("g" to listOf(geohash)),
                limit = limit
            )
        }

        /**
         * Create filter for geohash-scoped presence heartbeats only (kind 20001).
         * High-volume firehose (every participant rebroadcasts ~every 60s); only used
         * to refresh the participant list, so it is paused while backgrounded.
         */
        fun geohashPresence(geohash: String, since: Long? = null, limit: Int = 1000): NostrFilter {
            return NostrFilter(
                kinds = listOf(NostrKind.GEOHASH_PRESENCE),
                since = since?.let { (it / 1000).toInt() },
                tagFilters = mapOf("g" to listOf(geohash)),
                limit = limit
            )
        }

        /**
         * Create filter for mesh-bridge rendezvous messages (kind 20000) and presence
         * heartbeats (kind 20001) across a cell and its neighbor ring (`#r` tag).
         */
        fun bridgeRendezvous(
            cells: Collection<String>,
            since: Long? = null,
            limit: Int = 200
        ): NostrFilter {
            return NostrFilter(
                kinds = listOf(NostrKind.EPHEMERAL_EVENT, NostrKind.GEOHASH_PRESENCE),
                since = since?.let { (it / 1000).toInt() },
                tagFilters = mapOf("r" to cells.sorted()),
                limit = limit
            )
        }

        /**
         * Create filter for geohash-scoped Place Feed (kind 1 posts/replies, kind 7 reactions,
         * kind 5 deletions) across a center cell and its neighbors in a single REQ.
         * Matches iOS `NostrFilter.geohashFeed`.
         */
        fun geohashFeed(geohashes: List<String>, since: Long? = null, limit: Int = 200): NostrFilter {
            val normalized = geohashes.map { it.lowercase() }.distinct()
            return NostrFilter(
                kinds = listOf(NostrKind.TEXT_NOTE, NostrKind.REACTION, NostrKind.DELETION),
                since = since?.let { (it / 1000).toInt() },
                tagFilters = mapOf("g" to normalized),
                limit = limit
            )
        }

        /**
         * Place Feed posts and replies (kind 1) only. Requested separately from engagement so a
         * burst of reactions or deletions cannot use up the post limit.
         */
        fun placeFeedNotes(geohashes: List<String>, limit: Int = 200): NostrFilter = NostrFilter(
            kinds = listOf(NostrKind.TEXT_NOTE),
            tagFilters = mapOf("g" to geohashes.map { it.lowercase() }.distinct()),
            limit = limit
        )

        /** Place Feed engagement: kind 7 reactions and kind 5 deletions. */
        fun placeFeedEngagement(geohashes: List<String>, limit: Int = 500): NostrFilter = NostrFilter(
            kinds = listOf(NostrKind.REACTION, NostrKind.DELETION),
            tagFilters = mapOf("g" to geohashes.map { it.lowercase() }.distinct()),
            limit = limit
        )

        /**
         * NIP-09 deletions referencing specific events. Deletions from other Nostr clients need
         * not carry a `g` tag, so the geohash-scoped engagement filter would miss them.
         */
        fun placeFeedDeletionsFor(eventIds: List<String>): NostrFilter = NostrFilter(
            kinds = listOf(NostrKind.DELETION),
            tagFilters = mapOf("e" to eventIds.map { it.lowercase() }.distinct()),
            limit = eventIds.size
        )

        /** Specific kind-1 notes by id (thread roots or reacted-to posts outside the backlog). */
        fun placeFeedNotesById(ids: List<String>): NostrFilter = NostrFilter(
            ids = ids.map { it.lowercase() }.distinct(),
            kinds = listOf(NostrKind.TEXT_NOTE),
            limit = ids.size
        )

        /** Create filter for NIP-17 kind-10050 DM relay lists from specific authors. */
        fun dmRelayListsFor(authors: List<String>, limit: Int = authors.size.coerceAtLeast(1)): NostrFilter {
            return NostrFilter(
                authors = authors.map { it.lowercase() },
                kinds = listOf(NostrKind.DM_RELAY_LIST),
                limit = limit
            )
        }
    }

    internal fun toCore(): NostrFilterRecord = NostrFilterRecord(
        ids = ids,
        authors = authors,
        kinds = kinds?.map { it.toUInt() },
        since = since?.toLong(),
        until = until?.toLong(),
        limit = limit?.toUInt(),
        tagFilters = tagFilters?.entries
            ?.sortedBy { it.key }
            ?.map { (tag, values) -> NostrFilterTagEntry(tag = tag, values = values) }
            ?: emptyList()
    )

    /** Serialize NIP-01 filter JSON via `bitchat-core`. */
    fun toJson(): String = nostrFilterToJson(toCore())

    /** Check if this filter matches an event via `bitchat-core`. */
    fun matches(event: NostrEvent): Boolean =
        nostrFilterMatches(toCore(), event.toCoreEvent())

    /** Get all geohash values from g tag filter (if present). */
    fun getGeohashes(): List<String> = tagFilters?.get("g") ?: emptyList()
}
