package com.bitchat.android.nostr

import com.bitchat.core.nostrDmGiftWrapSinceMillis
import com.bitchat.core.nostrIsAcceptableGiftWrapTimestamp
import com.bitchat.core.nostrIsPlausibleRumorTimestamp
import com.google.gson.JsonElement

/**
 * Client-side timestamp windows for inbound Nostr DMs, backed by shared Rust `bitchat-core`
 * (formally verified with Kani).
 *
 * A relay that ignores the subscription `since` filter — or replays archived
 * events — must not inject stale or future-dated DMs. Preserve Android's
 * two-day offline delivery window rather than shortening it to iOS's one day.
 * The inner rumor timestamp is the sender's true send time; only the outer
 * gift wrap is NIP-17-randomized.
 */
object NostrTimestampPolicy {

    /** Millisecond cutoff consumed by NostrFilter.giftWrapsFor. */
    fun giftWrapSinceMillis(nowMillis: Long = System.currentTimeMillis()): Long =
        nostrDmGiftWrapSinceMillis(nowMillis)

    /**
     * Gson `asInt` truncates and wraps. A rumor timestamp is only usable when
     * `created_at` is a JSON number that fits in an Int with no fractional part.
     */
    fun exactJsonInt(element: JsonElement?): Int? {
        val primitive = element?.takeIf { it.isJsonPrimitive }?.asJsonPrimitive ?: return null
        if (!primitive.isNumber) return null
        val decimal = runCatching { primitive.asBigDecimal }.getOrNull() ?: return null
        if (decimal.stripTrailingZeros().scale() > 0) return null
        val value = runCatching { decimal.longValueExact() }.getOrNull() ?: return null
        if (value !in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) return null
        return value.toInt()
    }

    /**
     * Accept an inner rumor `created_at` inside
     * `[now − lookback − skew, now + skew]`.
     */
    fun isPlausibleRumorTimestamp(
        tsSeconds: Int,
        nowSeconds: Long = System.currentTimeMillis() / 1000L
    ): Boolean = nostrIsPlausibleRumorTimestamp(tsSeconds.toLong(), nowSeconds)

    /**
     * Accept an outer gift-wrap `created_at` that is not in the far future and
     * not older than the NIP-17 randomization ceiling plus delivery lookback
     * and clock skew. A two-day-old rumor may have a four-day-old wrapper.
     */
    fun isAcceptableGiftWrapTimestamp(
        createdAtSeconds: Int,
        nowSeconds: Long = System.currentTimeMillis() / 1000L
    ): Boolean = nostrIsAcceptableGiftWrapTimestamp(createdAtSeconds.toLong(), nowSeconds)
}
