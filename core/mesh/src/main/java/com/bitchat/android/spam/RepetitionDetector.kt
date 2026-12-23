package com.bitchat.android.spam

import com.bitchat.core.spamAlignTexts
import com.bitchat.core.spamCrossSimilarity
import com.bitchat.core.spamNormalizeText
import com.bitchat.core.spamSelfSimilarity
import com.bitchat.core.spamTrigramOverlap
import com.bitchat.core.spamTrigrams

/** Character autocorrelation and multi-peak alignment helpers delegated to `bitchat-core`. */
internal object RepetitionDetector {

    fun normalize(text: String, maxLength: Int): IntArray {
        val normalized = spamNormalizeText(text, maxLength.coerceAtLeast(0).toUInt())
        return IntArray(normalized.size) { normalized[it].toInt() }
    }

    fun selfSimilarity(text: IntArray): Double =
        spamSelfSimilarity(text.map(Int::toUInt))

    /** One diagonal of the cross-correlation: `b[j]` lined up under `a[j + shift]`. */
    data class Peak(val shift: Int, val matches: Int)

    /** How two texts line up: the peaks used and the share of the longer text they cover. */
    data class Alignment(val peaks: List<Peak>, val matches: Int, val score: Double)

    fun crossSimilarity(a: IntArray, b: IntArray, maxPeaks: Int = 3, minRun: Int = 3): Double =
        spamCrossSimilarity(
            a.map(Int::toUInt),
            b.map(Int::toUInt),
            maxPeaks.coerceAtLeast(0).toUInt(),
            minRun.coerceAtLeast(0).toUInt()
        )

    fun align(a: IntArray, b: IntArray, maxPeaks: Int = 3, minRun: Int = 3): Alignment {
        val aligned = spamAlignTexts(
            a.map(Int::toUInt),
            b.map(Int::toUInt),
            maxPeaks.coerceAtLeast(0).toUInt(),
            minRun.coerceAtLeast(0).toUInt()
        )
        return Alignment(
            peaks = aligned.peaks.map { Peak(it.shift, it.matches.toInt()) },
            matches = aligned.matches.toInt(),
            score = aligned.score
        )
    }

    fun trigrams(text: IntArray): IntArray =
        spamTrigrams(text.map(Int::toUInt)).toIntArray()

    fun trigramOverlap(a: IntArray, b: IntArray): Double =
        spamTrigramOverlap(a.toList(), b.toList())
}
