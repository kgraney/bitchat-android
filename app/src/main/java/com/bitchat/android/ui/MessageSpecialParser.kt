package com.bitchat.android.ui

import com.bitchat.core.RichTextTokenKindFfi
import com.bitchat.core.iosParityOpJson
import com.bitchat.core.richTextExtractSafeUrls
import com.bitchat.core.richTextFindStandaloneGeohashes
import com.google.gson.JsonObject
import com.google.gson.JsonParser

/**
 * Utilities for parsing special tokens in chat messages (geohashes, URLs, Lightning invoices/LNURLs).
 *
 * Backed by the linear-time, zero-backtracking UTF-16 tokenizers in `bitchat-core`.
 */
object MessageSpecialParser {
    data class GeohashMatch(val start: Int, val endExclusive: Int, val geohash: String)
    data class UrlMatch(
        val start: Int,
        val endExclusive: Int,
        val url: String,
        val openUrl: String = url
    )
    enum class LightningTokenKind { LIGHTNING_URI, BOLT11, LNURL }
    data class LightningMatch(
        val start: Int,
        val endExclusive: Int,
        val kind: LightningTokenKind,
        val raw: String,
        val normalizedUri: String
    )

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
                url = kind.displayText,
                openUrl = kind.openUrl
            )
        }
    }

    /**
     * Detect Lightning payment tokens (`lightning:...`, BOLT11 invoices, LNURL strings) via `bitchat-core`.
     */
    fun findLightningTokens(text: String): List<LightningMatch> {
        if (text.isEmpty()) return emptyList()
        val request = JsonObject().apply { addProperty("text", text) }
        val raw = runCatching { iosParityOpJson("extract_lightning_tokens", request.toString()) }
            .getOrNull() ?: return emptyList()
        val array = runCatching {
            JsonParser.parseString(raw).asJsonObject.getAsJsonArray("tokens")
        }.getOrNull() ?: return emptyList()
        return array.mapNotNull { element ->
            val obj = element.takeIf { it.isJsonObject }?.asJsonObject ?: return@mapNotNull null
            val kind = when (obj.get("kind")?.asString) {
                "lightning_uri" -> LightningTokenKind.LIGHTNING_URI
                "bolt11" -> LightningTokenKind.BOLT11
                "lnurl" -> LightningTokenKind.LNURL
                else -> return@mapNotNull null
            }
            val start = obj.get("start_utf16")?.asInt ?: return@mapNotNull null
            val end = obj.get("end_utf16")?.asInt ?: return@mapNotNull null
            val tokenRaw = obj.get("raw")?.asString ?: return@mapNotNull null
            val normalized = obj.get("normalized_uri")?.asString ?: return@mapNotNull null
            LightningMatch(
                start = start,
                endExclusive = end,
                kind = kind,
                raw = tokenRaw,
                normalizedUri = normalized
            )
        }
    }

    /** Normalize a raw Lightning URI, BOLT11 invoice, or LNURL to `lightning:...` via `bitchat-core`. */
    fun normalizeLightningUri(raw: String): String? {
        if (raw.isBlank()) return null
        val request = JsonObject().apply { addProperty("raw", raw) }
        val response = runCatching { iosParityOpJson("normalize_lightning_uri", request.toString()) }
            .getOrNull() ?: return null
        val uriElement = runCatching {
            JsonParser.parseString(response).asJsonObject.get("uri")
        }.getOrNull() ?: return null
        return if (uriElement.isJsonNull) null else uriElement.asString
    }
}
