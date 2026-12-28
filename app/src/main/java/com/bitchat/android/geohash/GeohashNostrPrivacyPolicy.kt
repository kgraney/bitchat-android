package com.bitchat.android.geohash

import com.bitchat.core.privacyFilterPassiveSamplingTargets
import com.bitchat.core.privacyFilterPresenceTargets
import com.bitchat.core.privacyShouldWarnSharePrecision

internal object GeohashNostrPrivacyPolicy {
    /**
     * Presence heartbeats (`kind 20001`) are strictly restricted to `{Region (2), Province (4), City (5)}`,
     * foreground-only, and live-location-only via `bitchat-core`.
     */
    fun livePresenceTargets(
        availableChannels: Collection<GeohashChannel>,
        liveLocationEnabled: Boolean,
        isForeground: Boolean = true,
    ): Set<String> = privacyFilterPresenceTargets(
        availableGeohashes = availableChannels.map { it.geohash },
        allowLiveLocation = liveLocationEnabled,
        isForeground = isForeground,
    ).toSet()

    /**
     * Passive sampling targets: combines user-selected bookmarks with live-location cells
     * capped at `<= City (5)` (never passively leaking Neighborhood/Block/Building precision)
     * via `bitchat-core`.
     */
    fun samplingTargets(
        liveLocationGeohashes: Collection<String>,
        userSelectedGeohashes: Collection<String>,
        liveLocationEnabled: Boolean,
        activeGeohash: String? = null,
    ): Set<String> = privacyFilterPassiveSamplingTargets(
        availableGeohashes = liveLocationGeohashes.toList(),
        bookmarkedGeohashes = userSelectedGeohashes.toList(),
        activeGeohash = activeGeohash,
        allowLiveLocation = liveLocationEnabled,
    ).toSet()

    /**
     * Passive channel sampling is capped at City (precision 5) via `bitchat-core` — Neighborhood
     * (6), Block (7), and Building (8) are never sampled passively. Explicit bookmarks remain
     * eligible at any valid precision because saving one is an intentional user action.
     */
    fun geohashesForSampling(
        availableChannels: List<GeohashChannel>,
        bookmarks: Collection<String>,
        activeGeohash: String? = null,
        liveLocationEnabled: Boolean = true,
    ): List<String> = privacyFilterPassiveSamplingTargets(
        availableGeohashes = availableChannels.map { it.geohash },
        bookmarkedGeohashes = bookmarks.toList(),
        activeGeohash = activeGeohash,
        allowLiveLocation = liveLocationEnabled,
    )

    fun shouldWarnSharePrecision(geohash: String): Boolean =
        privacyShouldWarnSharePrecision(geohash)
}
