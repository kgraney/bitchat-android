package com.bitchat.android.ui

import com.bitchat.core.cashuBareToken
import com.bitchat.core.cashuDecodeToken
import com.bitchat.core.cashuExtractTokens
import com.bitchat.core.cashuWalletUri
import com.bitchat.core.cashuWebRedeemUri
import java.math.BigDecimal
import java.util.Currency
import java.util.Locale

/**
 * Bounded, display-only Cashu token decoder backed by shared Rust `bitchat-core`
 * (strict JSON V3 + definite-length CBOR V4, formally verified with Kani).
 *
 * Tokens are bearer instruments, so this class never contacts a mint or attempts
 * to hold/redeem funds.
 */
object CashuTokenDecoder {
    /** Same limit as `bitchat-core` and iOS. */
    const val MAX_TOKEN_LENGTH = 160_000

    data class TokenInfo(
        val version: Char,
        val amount: Long?,
        val unit: String?,
        val mintHost: String?,
        val memo: String?
    ) {
        val displayAmount: String?
            get() = formatDisplayAmount(amount, unit)
    }

    internal fun formatDisplayAmount(
        amount: Long?,
        unit: String?,
        minorUnits: Map<String, Int> = platformMinorUnits,
    ): String? {
        val value = amount ?: return null
        val displayUnit = unit ?: "sat"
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
        val info = cashuDecodeToken(raw, strict) ?: return null
        val versionChar = info.version.firstOrNull() ?: return null
        return TokenInfo(
            version = versionChar,
            amount = info.amount,
            unit = info.unit,
            mintHost = info.mintHost,
            memo = info.memo
        )
    }

    fun extractTokens(text: String, max: Int = 3): List<String> =
        if (text.isEmpty() || max <= 0) emptyList() else cashuExtractTokens(text, max.toUInt())

    fun walletUri(token: String): String? = cashuWalletUri(token)

    fun webRedeemUri(token: String): String? = cashuWebRedeemUri(token)

    private val platformMinorUnits: Map<String, Int> by lazy {
        Currency.getAvailableCurrencies().associate { currency ->
            currency.currencyCode to currency.defaultFractionDigits
        }
    }
}
