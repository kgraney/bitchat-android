package com.bitchat.android.services

import com.bitchat.android.crypto.EncryptionService
import com.bitchat.android.util.AppConstants
import com.bitchat.android.util.hexEncodedString
import com.bitchat.core.VerificationQr as CoreVerificationQr
import com.bitchat.core.cryptoDecodeVerifyChallenge
import com.bitchat.core.cryptoDecodeVerifyResponse
import com.bitchat.core.cryptoEncodeVerifyChallenge
import com.bitchat.core.cryptoEncodeVerifyResponseWithSignature
import com.bitchat.core.cryptoGenerateVerificationNonceB64
import com.bitchat.core.cryptoQrTimestampSkewSeconds
import com.bitchat.core.cryptoVerificationQrCanonicalBytes
import com.bitchat.core.cryptoVerificationQrFromUrl
import com.bitchat.core.cryptoVerificationQrToUrl
import com.bitchat.core.cryptoVerifyResponseSignature
import com.bitchat.core.cryptoVerifyResponseSigningPreimage
import com.bitchat.core.cryptoVerifyScannedQr
import java.lang.ref.WeakReference

/**
 * QR verification helpers: schema, signing, and basic challenge/response helpers.
 * Wire encoding, canonical preimages, URL serialization/parsing, timestamp skew bounds,
 * and Ed25519 signature verification all delegate to `bitchat-core`.
 */
object VerificationService {
    private var encryptionServiceRef: WeakReference<EncryptionService>? = null

    fun configure(encryptionService: EncryptionService) {
        this.encryptionServiceRef = WeakReference(encryptionService)
    }

    data class VerificationQR(
        val v: Int,
        val noiseKeyHex: String,
        val signKeyHex: String,
        val npub: String?,
        val nickname: String,
        val ts: Long,
        val nonceB64: String,
        val sigHex: String
    ) {
        internal fun toCore(): CoreVerificationQr = CoreVerificationQr(
            v = v.toUInt(),
            noiseKeyHex = noiseKeyHex,
            signKeyHex = signKeyHex,
            npub = npub,
            nickname = nickname,
            ts = ts,
            nonceB64 = nonceB64,
            sigHex = sigHex
        )

        fun canonicalBytes(): ByteArray = cryptoVerificationQrCanonicalBytes(toCore())

        fun toUrlString(): String = cryptoVerificationQrToUrl(toCore())
    }

    fun buildMyQRString(nickname: String, npub: String?): String? {
        val service = encryptionServiceRef?.get() ?: return null
        val cache = Cache.last
        if (cache != null && cache.nickname == nickname && cache.npub == npub) {
            if (System.currentTimeMillis() - cache.builtAtMs < 60_000L) {
                return cache.value
            }
        }

        val noiseKey = service.getStaticPublicKey()?.hexEncodedString() ?: return null
        val signKey = service.getSigningPublicKey()?.hexEncodedString() ?: return null
        val ts = System.currentTimeMillis() / 1000L
        val nonceB64 = runCatching { cryptoGenerateVerificationNonceB64() }.getOrNull() ?: return null

        val payload = VerificationQR(
            v = 1,
            noiseKeyHex = noiseKey,
            signKeyHex = signKey,
            npub = npub,
            nickname = nickname,
            ts = ts,
            nonceB64 = nonceB64,
            sigHex = ""
        )

        val signature = service.signData(payload.canonicalBytes()) ?: return null
        val signed = payload.copy(sigHex = signature.hexEncodedString())
        val out = signed.toUrlString()
        Cache.last = CacheEntry(nickname, npub, System.currentTimeMillis(), out)
        return out
    }

    /** What a scanned code turned out to be. Only [Valid] may be acted on. */
    sealed interface ScannedQR {
        data class Valid(val qr: VerificationQR) : ScannedQR

        /** Properly signed, but its time is too far from this phone's clock, either way. */
        data object Expired : ScannedQR

        /** Something else, or a code that was tampered with. */
        data object Invalid : ScannedQR
    }

    fun readScannedQR(
        urlString: String,
        maxAgeSeconds: Long = AppConstants.Verification.QR_MAX_AGE_SECONDS
    ): ScannedQR {
        encryptionServiceRef?.get() ?: return ScannedQR.Invalid
        val parsed = cryptoVerificationQrFromUrl(urlString) ?: return ScannedQR.Invalid
        // Validate URL schema, X25519 key validity, and Ed25519 signature via bitchat-core
        // before checking freshness against our wall clock, so tampered old QRs return Invalid.
        val verified = cryptoVerifyScannedQr(urlString, parsed.ts, 0L) ?: return ScannedQR.Invalid

        val now = System.currentTimeMillis() / 1000L
        // Freshness in both directions: a future-dated timestamp must not
        // buy a QR a longer validity window than a fresh one gets. Extreme
        // timestamps saturate the skew instead of wrapping into an accepted age.
        if (verificationTimestampSkewSeconds(now, verified.ts) > maxAgeSeconds) return ScannedQR.Expired
        return ScannedQR.Valid(verified.toAndroid())
    }

    fun buildVerifyChallenge(noiseKeyHex: String, nonceA: ByteArray): ByteArray =
        cryptoEncodeVerifyChallenge(noiseKeyHex, nonceA)

    fun buildVerifyResponse(noiseKeyHex: String, nonceA: ByteArray): ByteArray? {
        val service = encryptionServiceRef?.get() ?: return null
        val preimage = cryptoVerifyResponseSigningPreimage(noiseKeyHex, nonceA)
        val sig = service.signData(preimage) ?: return null
        return cryptoEncodeVerifyResponseWithSignature(noiseKeyHex, nonceA, sig)
    }

    fun parseVerifyChallenge(data: ByteArray): Pair<String, ByteArray>? =
        cryptoDecodeVerifyChallenge(data)?.let { it.noiseKeyHex to it.nonceA }

    data class VerifyResponse(val noiseKeyHex: String, val nonceA: ByteArray, val signature: ByteArray) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false

            other as VerifyResponse

            if (noiseKeyHex != other.noiseKeyHex) return false
            if (!nonceA.contentEquals(other.nonceA)) return false
            if (!signature.contentEquals(other.signature)) return false

            return true
        }

        override fun hashCode(): Int {
            var result = noiseKeyHex.hashCode()
            result = 31 * result + nonceA.contentHashCode()
            result = 31 * result + signature.contentHashCode()
            return result
        }
    }

    fun parseVerifyResponse(data: ByteArray): VerifyResponse? =
        cryptoDecodeVerifyResponse(data)?.let {
            VerifyResponse(it.noiseKeyHex, it.nonceA, it.signature)
        }

    private data class CacheEntry(
        val nickname: String,
        val npub: String?,
        val builtAtMs: Long,
        val value: String
    )

    private object Cache {
        var last: CacheEntry? = null
    }
}

private fun CoreVerificationQr.toAndroid(): VerificationService.VerificationQR =
    VerificationService.VerificationQR(
        v = v.toInt(),
        noiseKeyHex = noiseKeyHex,
        signKeyHex = signKeyHex,
        npub = npub,
        nickname = nickname,
        ts = ts,
        nonceB64 = nonceB64,
        sigHex = sigHex
    )

/** Absolute age in seconds, saturating when the difference cannot fit in a Long. */
internal fun verificationTimestampSkewSeconds(nowSeconds: Long, qrTimestampSeconds: Long): Long =
    cryptoQrTimestampSkewSeconds(nowSeconds, qrTimestampSeconds)
