package com.bitchat.android.ui

import com.bitchat.core.RichTextTokenKindFfi
import com.bitchat.core.richTextExtractSafeUrls
import com.bitchat.core.richTextFindStandaloneGeohashes

/**
 * Utilities for parsing special tokens in chat messages (geohashes, URLs).
 *
 * Backed by the linear-time, zero-backtracking UTF-16 tokenizer in `bitchat-core`.
 */
object MessageSpecialParser {
    data class GeohashMatch(val start: Int, val endExclusive: Int, val geohash: String)
    data class UrlMatch(val start: Int, val endExclusive: Int, val url: String)

    /**
     * Finds standalone geohashes within [text]. A match is returned only when
     * the '#' token is not part of another word (e.g., not in '@anon#9qk2').
     */
    fun findStandaloneGeohashes(text: String): List<GeohashMatch> {
        if (text.isEmpty() || text.indexOf('#') < 0) return emptyList()
        return richTextFindStandaloneGeohashes(text).map { token ->
            GeohashMatch(
                start = token.startUtf16.toInt(),
                endExclusive = token.endUtf16.toInt(),
                geohash = token.normalized
            )
        }
    }

    /**
     * Detect safe `http(s)` URLs in text (explicit scheme, `www.*`, or bare domains).
     * Trailing sentence punctuation and unbalanced closing brackets are trimmed by `bitchat-core`.
     */
    fun findUrls(text: String): List<UrlMatch> {
        if (text.isEmpty() || (text.indexOf('.') < 0 && text.indexOf(':') < 0)) return emptyList()
        return richTextExtractSafeUrls(text).mapNotNull { token ->
            val kind = token.kind as? RichTextTokenKindFfi.Url ?: return@mapNotNull null
            UrlMatch(
                start = token.startUtf16.toInt(),
                endExclusive = token.endUtf16.toInt(),
                url = kind.displayText
            )
        }
    }
}
