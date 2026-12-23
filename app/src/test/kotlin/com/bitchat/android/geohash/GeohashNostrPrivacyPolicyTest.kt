package com.bitchat.android.geohash

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GeohashNostrPrivacyPolicyTest {
    @Test
    fun `disabled live location retains only user-selected sampling targets`() {
        val targets = GeohashNostrPrivacyPolicy.samplingTargets(
            liveLocationGeohashes = listOf("u4pru", "u4pr"),
            userSelectedGeohashes = listOf("9q8yy", "u4pr"),
            liveLocationEnabled = false
        )

        assertEquals(setOf("9q8yy", "u4pr"), targets)
    }

    @Test
    fun `enabled live location caps passive sampling at city precision while preserving bookmarks`() {
        val targets = GeohashNostrPrivacyPolicy.samplingTargets(
            liveLocationGeohashes = listOf("u4", "u4pr", "u4pru", "u4pruy", "u4pruyd", "u4pruydq"),
            userSelectedGeohashes = listOf("9q8yyk8", "u4pr"),
            liveLocationEnabled = true
        )

        assertEquals(setOf("u4", "u4pr", "u4pru", "9q8yyk8"), targets)
        assertFalse("u4pruy" in targets)
        assertFalse("u4pruyd" in targets)
        assertFalse("u4pruydq" in targets)
    }

    @Test
    fun `presence enforces coarse precisions, live consent, and foreground-only`() {
        val channels = listOf(
            GeohashChannel(GeohashChannelLevel.REGION, "u4"),
            GeohashChannel(GeohashChannelLevel.PROVINCE, "u4pr"),
            GeohashChannel(GeohashChannelLevel.CITY, "u4pru"),
            GeohashChannel(GeohashChannelLevel.NEIGHBORHOOD, "u4pruy"),
            GeohashChannel(GeohashChannelLevel.BLOCK, "u4pruyd"),
            GeohashChannel(GeohashChannelLevel.BUILDING, "u4pruydq"),
        )

        assertEquals(
            emptySet<String>(),
            GeohashNostrPrivacyPolicy.livePresenceTargets(channels, liveLocationEnabled = false, isForeground = true)
        )
        assertEquals(
            emptySet<String>(),
            GeohashNostrPrivacyPolicy.livePresenceTargets(channels, liveLocationEnabled = true, isForeground = false)
        )
        assertEquals(
            setOf("u4", "u4pr", "u4pru"),
            GeohashNostrPrivacyPolicy.livePresenceTargets(channels, liveLocationEnabled = true, isForeground = true)
        )
    }

    @Test
    fun `share precision warning triggers at neighborhood and finer`() {
        assertFalse(GeohashNostrPrivacyPolicy.shouldWarnSharePrecision("u4"))
        assertFalse(GeohashNostrPrivacyPolicy.shouldWarnSharePrecision("u4pru"))
        assertTrue(GeohashNostrPrivacyPolicy.shouldWarnSharePrecision("u4pruy"))
        assertTrue(GeohashNostrPrivacyPolicy.shouldWarnSharePrecision("u4pruydq"))
    }
}
