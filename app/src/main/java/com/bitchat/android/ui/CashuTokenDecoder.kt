package com.bitchat.android.ui

import com.bitchat.core.cashuBareToken
import com.bitchat.core.cashuDecodeToken
import com.bitchat.core.cashuExtractTokens
import com.bitchat.core.cashuWalletUri
import com.google.gson.JsonParser
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.StringReader
import java.math.BigDecimal
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.Currency
import java.util.Locale

/**
 * Bounded, display-only Cashu token decoder backed by shared Rust `bitchat-core`
 * (strict JSON V3 + definite-length CBOR V4, formally verified with Kani), layered with
 * upstream #1172 chip-spoof guards (display-mode duplicate JSON key rejection, canonical
 * single-mint enforcement, and full untruncated mint host reporting).
 *
 * Tokens are bearer instruments, so this class never contacts a mint or attempts
 * to hold/redeem funds.
 */
object CashuTokenDecoder {
    /** Same limit as `bitchat-core` and iOS. */
    const val MAX_TOKEN_LENGTH = 160_000
    private const val MAX_AMOUNT = 2_100_000_000_000_000L
    private const val MAX_JSON_DEPTH = 16
    private const val BITCOIN_BASE_UNIT = "sat"

    data class TokenInfo(
        val version: Char,
        val amount: Long?,
        val unit: String?,
        /** In full. If it does not fit, only its start may be cut off: its end says whose it is. */
        val mintHost: String?,
        val memo: String?
    ) {
        val displayAmount: String?
            get() = formatDisplayAmount(amount, unit)
    }

    /**
     * Bitcoin amounts use the BIP 177 notation: the base unit is the bitcoin, so 10,000 sat is
     * "₿10,000". Any other unit, "msat" and "btc" included, keeps the name the token gives it.
     */
    internal fun formatDisplayAmount(
        amount: Long?,
        unit: String?,
        minorUnits: Map<String, Int> = platformMinorUnits,
    ): String? {
        val value = amount ?: return null
        val displayUnit = unit ?: BITCOIN_BASE_UNIT
        if (displayUnit.equals(BITCOIN_BASE_UNIT, ignoreCase = true)) {
            return "₿" + String.format(Locale.ROOT, "%,d", value)
        }
        val minorDigits = minorUnits[displayUnit.uppercase(Locale.ROOT)]?.takeIf { it > 0 }
        val formatted = if (minorDigits == null) {
            value.toString()
        } else {
            BigDecimal.valueOf(value, minorDigits).toPlainString()
        }
        return "$formatted $displayUnit"
    }

    fun bareToken(raw: String): String? = cashuBareToken(raw)

    /**
     * Permissive decoding is suitable for display: unsupported but plausible
     * v4 CBOR still gets a generic chip. Strict decoding is required before
     * sending and accepts only a fully parsed token with a positive amount.
     */
    fun decode(raw: String, strict: Boolean = false): TokenInfo? {
        val token = bareToken(raw) ?: return null
        val coreInfo = cashuDecodeToken(token, strict) ?: return null
        val versionChar = coreInfo.version.firstOrNull() ?: return null
        val payload = decodeBase64Url(token.substring(6)) ?: return null
        return when (versionChar) {
            'A' -> when (val check = verifyV3SecurityAndMint(payload, strict)) {
                V3MintCheck.Rejected -> null
                is V3MintCheck.Valid -> TokenInfo(
                    version = 'A',
                    amount = coreInfo.amount,
                    unit = coreInfo.unit,
                    mintHost = check.mintHost,
                    memo = coreInfo.memo
                )
            }
            'B' -> when (val check = verifyV4Mint(payload)) {
                V4MintCheck.InvalidMint -> if (strict) null else TokenInfo('B', null, null, null, null)
                V4MintCheck.UnparsedCbor -> TokenInfo(
                    version = 'B',
                    amount = coreInfo.amount,
                    unit = coreInfo.unit,
                    mintHost = coreInfo.mintHost,
                    memo = coreInfo.memo
                )
                is V4MintCheck.Valid -> TokenInfo(
                    version = 'B',
                    amount = coreInfo.amount,
                    unit = coreInfo.unit,
                    mintHost = check.mintHost,
                    memo = coreInfo.memo
                )
            }
            else -> null
        }
    }

    fun extractTokens(text: String, max: Int = 3): List<String> =
        if (text.isEmpty() || max <= 0) emptyList() else cashuExtractTokens(text, max.toUInt())

    fun walletUri(token: String): String? = cashuWalletUri(token)

    private sealed interface V3MintCheck {
        data object Rejected : V3MintCheck
        data class Valid(val mintHost: String?) : V3MintCheck
    }

    private sealed interface V4MintCheck {
        data object InvalidMint : V4MintCheck
        data object UnparsedCbor : V4MintCheck
        data class Valid(val mintHost: String?) : V4MintCheck
    }

    private fun decodeBase64Url(input: String): ByteArray? {
        val normalized = input.replace('-', '+').replace('_', '/').trimEnd('=')
        val paddingCount = input.length - normalized.length
        if (paddingCount > 2) return null
        if (normalized.length % 4 == 1) return null
        if (paddingCount != 0 && paddingCount != (4 - normalized.length % 4) % 4) return null
        val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
        return runCatching { Base64.getDecoder().decode(padded) }.getOrNull()
    }

    /**
     * Enforces upstream #1172 chip-spoof invariants on V3 tokens until `bitchat-core` carries
     * them natively: rejects duplicate JSON keys in both strict and display modes, rejects
     * multi-mint / mixed-mint / invalid-mint tokens, ignores proof-less entry mints, and keeps
     * the full untruncated mint host.
     */
    private fun verifyV3SecurityAndMint(payload: ByteArray, strict: Boolean): V3MintCheck {
        val json = decodeTokenUtf8(payload) ?: return V3MintCheck.Rejected
        if (hasDuplicateOrInvalidJson(json)) return V3MintCheck.Rejected
        return runCatching {
            val root = JsonParser.parseString(json).asJsonObject
            val entries = root.getAsJsonArray("token")?.takeIf { it.size() > 0 }
                ?: return@runCatching V3MintCheck.Rejected
            var sawProofEntry = false
            var canonicalMintUrl: String? = null
            var mintHost: String? = null
            for (entryElement in entries) {
                val entry = entryElement.takeIf { it.isJsonObject }?.asJsonObject
                if (entry == null) {
                    if (strict) return@runCatching V3MintCheck.Rejected
                    continue
                }
                val proofs = entry.get("proofs")?.takeIf { it.isJsonArray }?.asJsonArray
                if (proofs == null || proofs.size() == 0) {
                    if (strict) return@runCatching V3MintCheck.Rejected
                    continue
                }
                var entrySawAmount = false
                for (proofElement in proofs) {
                    val amountElement = proofElement.takeIf { it.isJsonObject }?.asJsonObject?.get("amount")
                    val value = amountElement?.takeIf {
                        it.isJsonPrimitive && it.asJsonPrimitive.isNumber
                    }?.let { runCatching { it.asBigDecimal.longValueExact() }.getOrNull() }
                    if (value == null || value <= 0 || value > MAX_AMOUNT) {
                        if (strict) return@runCatching V3MintCheck.Rejected
                        continue
                    }
                    entrySawAmount = true
                }
                if (!entrySawAmount) continue
                val rawMint = entry.get("mint")?.takeIf { !it.isJsonNull }
                val parsedMint = if (rawMint != null) {
                    rawMint.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }
                        ?.asString
                        ?.let(::canonicalMint)
                        ?: return@runCatching V3MintCheck.Rejected
                } else {
                    null
                }
                if (sawProofEntry) {
                    if (parsedMint?.first != canonicalMintUrl) return@runCatching V3MintCheck.Rejected
                } else {
                    canonicalMintUrl = parsedMint?.first
                    mintHost = parsedMint?.second
                    sawProofEntry = true
                }
            }
            V3MintCheck.Valid(mintHost)
        }.getOrDefault(V3MintCheck.Rejected)
    }

    /**
     * Enforces upstream #1172 mint-identity validation on V4 CBOR tokens: rejects non-text or
     * invalid mint URLs (e.g. userinfo, non-http/https, invalid port) and returns the full host.
     */
    private fun verifyV4Mint(payload: ByteArray): V4MintCheck {
        val root = CborReader(payload).parseComplete() as? CborValue.MapValue
            ?: return V4MintCheck.UnparsedCbor
        var mintHost: String? = null
        for ((key, value) in root.pairs) {
            if ((key as? CborValue.Text)?.value == "m") {
                mintHost = canonicalMint((value as? CborValue.Text)?.value)?.second
                    ?: return V4MintCheck.InvalidMint
            }
        }
        return V4MintCheck.Valid(mintHost)
    }

    /**
     * Gson keeps only one value when a JSON object repeats a key (including via `\uXXXX`
     * escapes), so the displayed total or metadata and the bytes a wallet redeems could
     * disagree. Both display and strict decoding walk the stream with [JsonReader] to
     * reject duplicate object keys and non-strict JSON syntax.
     */
    private fun hasDuplicateOrInvalidJson(json: String): Boolean = runCatching {
        JsonReader(StringReader(json)).use { reader ->
            reader.strictness = Strictness.STRICT
            if (!validateJsonValueNoDuplicateKeys(reader, depth = 0)) return@runCatching true
            reader.peek() != JsonToken.END_DOCUMENT
        }
    }.getOrDefault(true)

    private fun validateJsonValueNoDuplicateKeys(reader: JsonReader, depth: Int): Boolean {
        if (depth >= MAX_JSON_DEPTH) return false
        return when (reader.peek()) {
            JsonToken.BEGIN_OBJECT -> {
                reader.beginObject()
                val keys = HashSet<String>()
                while (reader.hasNext()) {
                    val name = reader.nextName()
                    if (!keys.add(name)) return false
                    if (!validateJsonValueNoDuplicateKeys(reader, depth + 1)) return false
                }
                reader.endObject()
                true
            }
            JsonToken.BEGIN_ARRAY -> {
                reader.beginArray()
                while (reader.hasNext()) {
                    if (!validateJsonValueNoDuplicateKeys(reader, depth + 1)) return false
                }
                reader.endArray()
                true
            }
            JsonToken.STRING, JsonToken.NUMBER -> {
                reader.nextString()
                true
            }
            JsonToken.BOOLEAN -> {
                reader.nextBoolean()
                true
            }
            JsonToken.NULL -> {
                reader.nextNull()
                true
            }
            else -> false
        }
    }

    private fun canonicalMint(value: String?): Pair<String, String>? {
        val raw = value?.takeIf { it.length <= 512 } ?: return null
        val uri = runCatching { URI(raw) }.getOrNull() ?: return null
        val scheme = uri.scheme?.lowercase(Locale.ROOT)?.takeIf { it == "http" || it == "https" } ?: return null
        if (uri.rawUserInfo != null) return null
        val host = uri.host?.takeIf { it.isNotEmpty() }?.lowercase(Locale.ROOT) ?: return null
        if (uri.port != -1 && uri.port !in 1..65535) return null
        val defaultPort = if (scheme == "https") 443 else 80
        val port = uri.port.takeIf { it != -1 && it != defaultPort }
        val path = uri.rawPath.orEmpty().takeUnless { it == "/" }.orEmpty()
        val query = uri.rawQuery?.let { "?$it" }.orEmpty()
        val fragment = uri.rawFragment?.let { "#$it" }.orEmpty()
        val canonical = buildString {
            append(scheme).append("://").append(host)
            if (port != null) append(':').append(port)
            append(path).append(query).append(fragment)
        }
        return canonical to host
    }

    private val platformMinorUnits: Map<String, Int> by lazy {
        Currency.getAvailableCurrencies().associate { currency ->
            currency.currencyCode to currency.defaultFractionDigits
        }
    }
}

private fun decodeTokenUtf8(bytes: ByteArray): String? = runCatching {
    StandardCharsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(bytes)).toString()
}.getOrNull()

private sealed interface CborValue {
    data class Unsigned(val value: Long) : CborValue
    data class Text(val value: String) : CborValue
    data class ArrayValue(val values: List<CborValue>) : CborValue
    data class MapValue(val pairs: List<Pair<CborValue, CborValue>>) : CborValue
    data object Opaque : CborValue
}

private class CborReader(private val bytes: ByteArray) {
    private var index = 0
    private var itemBudget = 50_000

    fun parseComplete(): CborValue? {
        val value = parseValue(0) ?: return null
        return value.takeIf { index == bytes.size }
    }

    private fun parseValue(depth: Int): CborValue? {
        if (depth >= 16 || itemBudget-- <= 0) return null
        val (major, argument) = readHead() ?: return null
        return when (major) {
            0 -> CborValue.Unsigned(argument.takeIf { it <= Long.MAX_VALUE }?.toLong() ?: return null)
            1 -> CborValue.Opaque
            2 -> if (readBytes(argument) != null) CborValue.Opaque else null
            3 -> readBytes(argument)?.let(::decodeTokenUtf8)?.let(CborValue::Text)
            4 -> parseContainer(argument, depth) { CborValue.ArrayValue(it) }
            5 -> {
                if (argument > 10_000 || argument > itemBudget / 2) return null
                val pairs = ArrayList<Pair<CborValue, CborValue>>(argument.coerceAtMost(64).toInt())
                val textKeys = HashSet<String>()
                repeat(argument.toInt()) {
                    val key = parseValue(depth + 1) ?: return null
                    val value = parseValue(depth + 1) ?: return null
                    if (key is CborValue.Text && !textKeys.add(key.value)) return null
                    pairs += key to value
                }
                CborValue.MapValue(pairs)
            }
            6 -> parseValue(depth + 1)
            7 -> CborValue.Opaque
            else -> null
        }
    }

    private fun parseContainer(
        count: Long,
        depth: Int,
        wrap: (List<CborValue>) -> CborValue
    ): CborValue? {
        if (count > 10_000 || count > itemBudget) return null
        val values = ArrayList<CborValue>(count.coerceAtMost(64).toInt())
        repeat(count.toInt()) { values += parseValue(depth + 1) ?: return null }
        return wrap(values)
    }

    private fun readHead(): Pair<Int, Long>? {
        if (index >= bytes.size) return null
        val head = bytes[index++].toInt() and 0xff
        val major = head ushr 5
        val info = head and 0x1f
        val argument = when (info) {
            in 0..23 -> info.toLong()
            24 -> readUInt(1)
            25 -> readUInt(2)
            26 -> readUInt(4)
            27 -> readUInt(8)
            else -> null
        } ?: return null
        return major to argument
    }

    private fun readUInt(width: Int): Long? {
        if (bytes.size - index < width) return null
        var value = 0L
        repeat(width) {
            val next = bytes[index++].toLong() and 0xff
            if (value > (Long.MAX_VALUE - next) ushr 8) return null
            value = (value shl 8) or next
        }
        return value
    }

    private fun readBytes(count: Long): ByteArray? {
        if (count < 0 || count > bytes.size - index) return null
        val end = index + count.toInt()
        return bytes.copyOfRange(index, end).also { index = end }
    }
}
