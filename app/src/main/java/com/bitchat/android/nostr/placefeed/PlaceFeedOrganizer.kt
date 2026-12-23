package com.bitchat.android.nostr.placefeed

import com.bitchat.core.PlaceFeedFilter as CorePlaceFeedFilter
import com.bitchat.core.PlaceFeedPostSummary as CorePlaceFeedPostSummary
import com.bitchat.core.PlaceFeedSort as CorePlaceFeedSort
import com.bitchat.core.placeFeedEngagementScore
import com.bitchat.core.placeFeedOrganizePosts

/**
 * Pure deterministic sorting, filtering, and search organizer for Place Feed posts,
 * backed by shared Rust `bitchat-core`.
 */
object PlaceFeedOrganizer {

    /**
     * Engagement score used by [PlaceFeedSort.TOP]. Weights discussion (replies) highest,
     * then reactions, plus a small bonus for validated NIP-13 PoW.
     */
    fun engagementScore(
        post: PlaceFeedPost,
        replyCount: Int,
        reactionCount: Int
    ): Int = placeFeedEngagementScore(
        powDifficulty = post.powDifficulty.coerceAtLeast(0).toUInt(),
        replyCount = replyCount.coerceAtLeast(0).toUInt(),
        reactionCount = reactionCount.coerceAtLeast(0).toUInt()
    ).toInt()

    fun organize(
        posts: List<PlaceFeedPost>,
        sort: PlaceFeedSort,
        filter: PlaceFeedFilter,
        query: String = "",
        blockedPubkeys: Set<String> = emptySet(),
        replyCount: (String) -> Int = { 0 },
        reactionCount: (String) -> Int = { 0 },
        isTrusted: (PlaceFeedPost) -> Boolean = { false }
    ): List<PlaceFeedPost> {
        if (posts.isEmpty()) return emptyList()
        val postById = LinkedHashMap<String, PlaceFeedPost>(posts.size)
        val summaries = posts.map { post ->
            postById.putIfAbsent(post.id, post)
            CorePlaceFeedPostSummary(
                id = post.id,
                pubkey = post.pubkey,
                content = post.content,
                createdAtSecs = post.createdAtSeconds,
                nickname = post.nickname,
                isUrgent = post.isUrgent,
                powDifficulty = post.powDifficulty.coerceAtLeast(0).toUInt(),
                isTeleported = post.isTeleported,
                replyCount = if (sort == PlaceFeedSort.TOP) replyCount(post.id).coerceAtLeast(0).toUInt() else 0u,
                reactionCount = if (sort == PlaceFeedSort.TOP) reactionCount(post.id).coerceAtLeast(0).toUInt() else 0u,
                isTrusted = if (filter == PlaceFeedFilter.TRUSTED) isTrusted(post) else false
            )
        }
        val coreSort = when (sort) {
            PlaceFeedSort.LATEST -> CorePlaceFeedSort.LATEST
            PlaceFeedSort.TOP -> CorePlaceFeedSort.TOP
        }
        val coreFilter = when (filter) {
            PlaceFeedFilter.ALL -> CorePlaceFeedFilter.ALL
            PlaceFeedFilter.LOCAL_ONLY -> CorePlaceFeedFilter.LOCAL_ONLY
            PlaceFeedFilter.VERIFIED_POW -> CorePlaceFeedFilter.VERIFIED_POW
            PlaceFeedFilter.TRUSTED -> CorePlaceFeedFilter.TRUSTED
        }
        return placeFeedOrganizePosts(
            posts = summaries,
            sort = coreSort,
            filter = coreFilter,
            query = query,
            blockedPubkeys = blockedPubkeys.toList()
        ).mapNotNull { postById[it] }
    }
}
