package com.bitchat.android.ui

import kotlin.math.roundToInt
import com.bitchat.android.util.RtlBidiHelper
import com.bitchat.android.R
import androidx.compose.ui.res.stringResource
import androidx.compose.runtime.Composable
import com.bitchat.android.geohash.GeohashChannelLevel
import com.bitchat.core.GeohashChannelLevelFfi
import com.bitchat.core.privacyGeohashLevelForLength
import com.bitchat.core.privacyGeohashMaxCoverageMeters
import java.util.Locale

internal fun geohashLevelForLength(length: Int): GeohashChannelLevel =
    when (privacyGeohashLevelForLength(length.coerceAtLeast(0).toUInt())) {
        GeohashChannelLevelFfi.REGION -> GeohashChannelLevel.REGION
        GeohashChannelLevelFfi.PROVINCE -> GeohashChannelLevel.PROVINCE
        GeohashChannelLevelFfi.CITY -> GeohashChannelLevel.CITY
        GeohashChannelLevelFfi.NEIGHBORHOOD -> GeohashChannelLevel.NEIGHBORHOOD
        GeohashChannelLevelFfi.BLOCK -> GeohashChannelLevel.BLOCK
        GeohashChannelLevelFfi.BUILDING -> GeohashChannelLevel.BUILDING
    }

internal fun geohashMaxCoverageMeters(precision: Int): Double =
    privacyGeohashMaxCoverageMeters(precision)

/** Roughly how far a cell of this precision reaches: `~5000 km`. */
@Composable
internal fun geohashCoverage(precision: Int): String {
    val meters = geohashMaxCoverageMeters(precision)
    val kilometers = meters / 1000.0
    val distance = if (kilometers >= 1) {
        val digits = if (kilometers >= 100) "%.0f" else "%.1f"
        stringResource(R.string.crew_distance_kilometers, String.format(Locale.US, digits, kilometers))
    } else {
        stringResource(R.string.crew_distance_meters, meters.roundToInt())
    }
    return RtlBidiHelper.isolate("~$distance")
}
