package com.bitchat.android.favorites

import com.bitchat.android.crypto.NostrBindingProof
import com.bitchat.android.services.ContactIdentityResolver

data class FavoriteControlMessage(
    val isFavorite: Boolean,
    val npub: String?,
    val boundNoisePublicKey: ByteArray? = null,
    val boundSigningPublicKey: ByteArray? = null,
    val bindingSignature: ByteArray? = null,
    val hasValidBinding: Boolean = false,
    val hasInvalidBinding: Boolean = false
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false
        other as FavoriteControlMessage
        if (isFavorite != other.isFavorite) return false
        if (npub != other.npub) return false
        if (!nullableContentEquals(boundNoisePublicKey, other.boundNoisePublicKey)) return false
        if (!nullableContentEquals(boundSigningPublicKey, other.boundSigningPublicKey)) return false
        if (!nullableContentEquals(bindingSignature, other.bindingSignature)) return false
        if (hasValidBinding != other.hasValidBinding) return false
        if (hasInvalidBinding != other.hasInvalidBinding) return false
        return true
    }

    override fun hashCode(): Int {
        var result = isFavorite.hashCode()
        result = 31 * result + (npub?.hashCode() ?: 0)
        result = 31 * result + (boundNoisePublicKey?.contentHashCode() ?: 0)
        result = 31 * result + (boundSigningPublicKey?.contentHashCode() ?: 0)
        result = 31 * result + (bindingSignature?.contentHashCode() ?: 0)
        result = 31 * result + hasValidBinding.hashCode()
        result = 31 * result + hasInvalidBinding.hashCode()
        return result
    }

    companion object {
        private const val FAVORITED = "[FAVORITED]"
        private const val UNFAVORITED = "[UNFAVORITED]"

        private fun nullableContentEquals(a: ByteArray?, b: ByteArray?): Boolean = when {
            a == null && b == null -> true
            a != null && b != null -> a.contentEquals(b)
            else -> false
        }

        /**
         * Parses both legacy 2-field (`[FAVORITED]:<npub>`, `[UNFAVORITED]:<npub>`) and
         * iOS 5-field signed bundles (`[FAVORITED]:<npub>:<b64url(noise)>:<b64url(sign)>:<b64url(sig)>`).
         *
         * When a 5-field bundle is present, the BIP-340 Schnorr proof MUST verify or `npub`
         * is rejected (fail-closed) so a forged bundle cannot attach a victim's npub.
         */
        fun parse(content: String): FavoriteControlMessage? {
            val trimmed = content.trim()
            val isFavorite = when {
                trimmed == FAVORITED || trimmed.startsWith("$FAVORITED:") -> true
                trimmed == UNFAVORITED || trimmed.startsWith("$UNFAVORITED:") -> false
                else -> return null
            }

            val parts = trimmed.split(":")
            if (isFavorite && parts.size >= 5) {
                val verified = NostrBindingProof.parseAndVerifySignedFavoritePayload(trimmed)
                    ?: return FavoriteControlMessage(
                        isFavorite = true,
                        npub = null,
                        hasValidBinding = false,
                        hasInvalidBinding = true
                    )
                return FavoriteControlMessage(
                    isFavorite = true,
                    npub = verified.npub,
                    boundNoisePublicKey = verified.noisePublicKey,
                    boundSigningPublicKey = verified.signingPublicKey,
                    bindingSignature = verified.signature,
                    hasValidBinding = true,
                    hasInvalidBinding = false
                )
            }
            if (parts.size > 2) {
                return FavoriteControlMessage(
                    isFavorite = isFavorite,
                    npub = null,
                    hasValidBinding = false,
                    hasInvalidBinding = true
                )
            }

            val encodedKey = parts.getOrNull(1)?.trim().orEmpty()
            val npub = encodedKey
                .takeIf { it.isNotEmpty() }
                ?.let { ContactIdentityResolver.nostrPubkeyHex(it) }
                ?.let { ContactIdentityResolver.npubFromHex(it) }
            return FavoriteControlMessage(isFavorite = isFavorite, npub = npub)
        }

        fun encode(isFavorite: Boolean, npub: String?): String {
            val prefix = if (isFavorite) FAVORITED else UNFAVORITED
            return "$prefix:${npub.orEmpty()}"
        }

        /**
         * Encodes an iOS-compatible 5-field signed `[FAVORITED]` bundle binding the sender's
         * Noise X25519 key and Ed25519 signing key to their Nostr `npub`. Falls back to the
         * legacy 2-field format if key material is unavailable or `isFavorite` is false.
         */
        fun encodeSigned(
            isFavorite: Boolean,
            npub: String?,
            noisePublicKey: ByteArray?,
            signingPublicKey: ByteArray?,
            nostrPrivateKeyHex: String?
        ): String {
            if (!isFavorite ||
                npub.isNullOrBlank() ||
                noisePublicKey == null ||
                signingPublicKey == null ||
                nostrPrivateKeyHex.isNullOrBlank()
            ) {
                return encode(isFavorite, npub)
            }
            val pubkeyHex = ContactIdentityResolver.nostrPubkeyHex(npub)
                ?: return encode(true, npub)
            val normalizedNpub = ContactIdentityResolver.npubFromHex(pubkeyHex)
                ?: return encode(true, npub)
            val derivedPubkeyHex = NostrBindingProof.deriveXOnlyPublicKeyHex(nostrPrivateKeyHex)
            if (derivedPubkeyHex == null || !derivedPubkeyHex.equals(pubkeyHex, ignoreCase = true)) {
                return encode(true, normalizedNpub)
            }
            val signature = NostrBindingProof.signBinding(
                noisePublicKey = noisePublicKey,
                signingPublicKey = signingPublicKey,
                nostrPrivateKeyHex = nostrPrivateKeyHex
            ) ?: return encode(true, normalizedNpub)
            return NostrBindingProof.encodeSignedFavoritePayload(
                npub = normalizedNpub,
                noisePublicKey = noisePublicKey,
                signingPublicKey = signingPublicKey,
                signature = signature
            )
        }
    }
}
