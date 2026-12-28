package com.bitchat.android.ui

import com.bitchat.core.cashuBareToken
import com.bitchat.core.cashuDecodeToken
import com.bitchat.core.cashuExtractTokens
import com.bitchat.core.cashuFormatDisplayAmount
import com.bitchat.core.cashuWalletUri
import java.util.Currency
import java.util.Locale

/**
 * Bounded, display-only Cashu token decoder backed by shared Rust `bitchat-core`
 * (strict JSON V3 + definite-length CBOR V4, #1172 chip-spoof guards, full mint host
 * reporting, BIP-177 amount formatting, formally verified with Kani).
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
        val minorDigits = unit
            ?.let { minorUnits[it.uppercase(Locale.ROOT)] }
            ?.takeIf { it > 0 }
            ?.toUInt()
        return cashuFormatDisplayAmount(value, unit, minorDigits)
    }

    fun bareToken(raw: String): String? = cashuBareToken(raw)

    /**
     * Permissive decoding is suitable for display: unsupported but plausible
     * v4 CBOR still gets a generic chip. Strict decoding is required before
     * sending and accepts only a fully parsed token with a positive amount.
     */
    fun decode(raw: String, strict: Boolean = false): TokenInfo? {
        val coreInfo = cashuDecodeToken(raw, strict) ?: return null
        val versionChar = coreInfo.version.firstOrNull() ?: return null
        return TokenInfo(
            version = versionChar,
            amount = coreInfo.amount,
            unit = coreInfo.unit,
            mintHost = coreInfo.mintHost,
            memo = coreInfo.memo
        )
    }

    fun extractTokens(text: String, max: Int = 3): List<String> =
        if (text.isEmpty() || max <= 0) emptyList() else cashuExtractTokens(text, max.toUInt())

    fun walletUri(token: String): String? = cashuWalletUri(token)

    private val platformMinorUnits: Map<String, Int> by lazy {
        Currency.getAvailableCurrencies().associate { currency ->
            currency.currencyCode to currency.defaultFractionDigits
        }
    }
}
