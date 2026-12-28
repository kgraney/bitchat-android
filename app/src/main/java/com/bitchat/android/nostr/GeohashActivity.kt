package com.bitchat.android.nostr

import com.bitchat.core.GeohashActivityAggregator as CoreGeohashActivityAggregator
import com.bitchat.core.GeohashChannelActivityFfi
import com.bitchat.core.geohashActivityWithin
import com.bitchat.core.geohashEstimateDistinctCounts

/** Recent public activity in one exact geohash channel, as seen on the globe picker. */
data class GeohashChannelActivity(
    val geohash: String,
    val latitude: Double,
    val longitude: Double,
    /** Distinct people with a heartbeat or message inside the presence window. */
    val online: Int,
    /** Distinct people who wrote in the channel inside the chat window. */
    val chatters: Int,
    /** Chat messages inside the chat window. */
    val messages: Int,
    /** Distinct people across both windows; this is what a marker shows. */
    val people: Int,
    /** Newest event, epoch seconds. */
    val lastActiveAt: Long
) {
    internal fun toCore(): GeohashChannelActivityFfi = GeohashChannelActivityFfi(
        geohash = geohash,
        latitude = latitude,
        longitude = longitude,
        online = online.coerceAtLeast(0).toUInt(),
        chatters = chatters.coerceAtLeast(0).toUInt(),
        messages = messages.coerceAtLeast(0).toUInt(),
        people = people.coerceAtLeast(0).toUInt(),
        lastActiveAtSecs = lastActiveAt
    )

    companion object {
        internal fun fromCore(core: GeohashChannelActivityFfi): GeohashChannelActivity =
            GeohashChannelActivity(
                geohash = core.geohash,
                latitude = core.latitude,
                longitude = core.longitude,
                online = core.online.toInt(),
                chatters = core.chatters.toInt(),
                messages = core.messages.toInt(),
                people = core.people.toInt(),
                lastActiveAt = core.lastActiveAtSecs
            )
    }
}

data class GeohashActivitySnapshot(
    /** Channels ordered by [GeohashChannelActivity.people], busiest first. */
    val channels: List<GeohashChannelActivity>,
    /** Estimated people online worldwide; see [estimateDistinctPeople]. */
    val totalOnline: Int,
    /** Channels with at least one message inside the chat window. */
    val activeChats: Int
) {
    private val byGeohash: Map<String, GeohashChannelActivity> by lazy { channels.associateBy { it.geohash } }

    fun channel(geohash: String): GeohashChannelActivity? = byGeohash[geohash]

    /**
     * Everything going on in [geohash], the smaller areas inside it included: a region is not
     * quiet just because its people all write in a city channel. Messages add up, people are
     * estimated as in [estimateDistinctPeople], and the position stays the area's own. Null when
     * nothing inside it is active.
     */
    fun activityWithin(geohash: String): GeohashChannelActivity? {
        if (geohash.isEmpty()) return null
        val own = byGeohash[geohash]
        if (own != null && channels.count { it.geohash.startsWith(geohash) } == 1) return own
        return geohashActivityWithin(channels.map { it.toCore() }, geohash)
            ?.let(GeohashChannelActivity::fromCore)
    }

    companion object {
        val EMPTY = GeohashActivitySnapshot(emptyList(), 0, 0)
    }
}

/**
 * Estimates distinct people across [channels], delegated to `bitchat-core`.
 *
 * Clients heartbeat into several nested channels at once (region, province and city), each under
 * a channel-specific identity, so summing double counts. Each person appears about once per
 * precision level, so the busiest level is the honest estimate.
 */
fun estimateDistinctPeople(
    channels: Collection<GeohashChannelActivity>,
    count: (GeohashChannelActivity) -> Int = { it.people }
): Int {
    if (channels.isEmpty()) return 0
    val precisions = ArrayList<UInt>(channels.size)
    val counts = ArrayList<UInt>(channels.size)
    for (ch in channels) {
        precisions.add(ch.geohash.length.coerceAtLeast(0).toUInt())
        counts.add(count(ch).coerceAtLeast(0).toUInt())
    }
    return geohashEstimateDistinctCounts(precisions, counts).toInt()
}

/**
 * The one rule for "who is in a geohash channel", shared by the channel sheet and the globe,
 * backed by shared Rust `bitchat-core`'s [CoreGeohashActivityAggregator].
 */
class GeohashActivityAggregator(
    presenceWindowMillis: Long = PRESENCE_WINDOW_SECONDS * 1_000,
    chatWindowMillis: Long = CHAT_WINDOW_SECONDS * 1_000,
    maxChannels: Int = MAX_CHANNELS
) {
    private val core = CoreGeohashActivityAggregator(
        presenceWindowMs = presenceWindowMillis,
        chatWindowMs = chatWindowMillis,
        maxChannels = maxChannels.coerceAtLeast(1).toUInt()
    )

    val geohashes: Set<String> get() = core.geohashes().toSet()

    /** Records one kind-20000/20001 event. Returns true when the aggregate changed. */
    fun record(
        kind: Int,
        eventId: String,
        pubkey: String,
        geohash: String,
        createdAtMillis: Long,
        content: String,
        nowMillis: Long
    ): Boolean {
        if (kind < 0) return false
        return core.record(
            kind = kind.toUInt(),
            eventId = eventId,
            pubkey = pubkey,
            geohash = geohash,
            createdAtMs = createdAtMillis,
            content = content,
            nowMs = nowMillis
        )
    }

    /** Records that [pubkey] was seen in [geohash] without writing publicly (e.g. a geohash DM). */
    fun recordPresence(geohash: String, pubkey: String, atMillis: Long, nowMillis: Long): Boolean =
        core.recordPresence(geohash, pubkey, atMillis, nowMillis)

    /** Drops activity that left its window. Returns true when anything was removed. */
    fun prune(nowMillis: Long): Boolean = core.prune(nowMillis)

    /** People counted in [geohash] right now, with their newest activity in milliseconds. */
    fun activePeople(geohash: String, nowMillis: Long): Map<String, Long> =
        core.activePeople(geohash, nowMillis).associate { it.pubkey to it.lastSeenMs }

    /**
     * Every channel under the rule. [exclude] drops identities (blocked users) from every count
     * so the globe and the channel sheet agree.
     */
    fun snapshot(nowMillis: Long, exclude: (String) -> Boolean = { false }): GeohashActivitySnapshot {
        val excluded = core.trackedPubkeys().filter(exclude)
        val snap = core.snapshot(nowMillis, excluded)
        return GeohashActivitySnapshot(
            channels = snap.channels.map(GeohashChannelActivity::fromCore),
            totalOnline = snap.totalOnline.toInt(),
            activeChats = snap.activeChats.toInt()
        )
    }

    fun clear() = core.clear()

    companion object {
        const val PRESENCE_WINDOW_SECONDS = 300L
        const val CHAT_WINDOW_SECONDS = 3_600L
        private const val MAX_CHANNELS = 600
    }
}
