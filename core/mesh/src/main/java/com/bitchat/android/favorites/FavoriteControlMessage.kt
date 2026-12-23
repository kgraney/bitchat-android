package com.bitchat.android.favorites

import com.bitchat.core.FriendInviteRecord
import com.bitchat.core.nostrEncodeFavoriteControl
import com.bitchat.core.nostrEncodeSignedFavoriteControl
import com.bitchat.core.nostrFriendInviteCreateSigned
import com.bitchat.core.nostrFriendInviteParseFromText
import com.bitchat.core.nostrFriendInviteSignBinding
import com.bitchat.core.nostrFriendInviteToDeepLinkUrl
import com.bitchat.core.nostrFriendInviteToFavoriteAcceptancePayload
import com.bitchat.core.nostrFriendInviteToUniversalUrl
import com.bitchat.core.nostrIsFavoriteControlContent
import com.bitchat.core.nostrParseFavoriteControl

data class FavoriteControlMessage(
    val isFavorite: Boolean,
    val npub: String?,
    val noisePublicKey: ByteArray? = null,
    val signingPublicKey: ByteArray? = null,
    val bindingSignature: ByteArray? = null,
    val ed25519BindingSignature: ByteArray? = null,
    val rawNpubToken: String? = null,
    val isRouteRefresh: Boolean = false
) {
    val hasVerifiedBinding: Boolean
        get() = npub != null && noisePublicKey != null && signingPublicKey != null && bindingSignature != null

    val hasVerifiedEd25519Binding: Boolean
        get() = hasVerifiedBinding && ed25519BindingSignature != null

    /** Chat notice shown when [peerName] sends us this control. */
    fun notice(peerName: String, weFavoriteThem: Boolean): String {
        val action = if (isFavorite) "favorited" else "unfavorited"
        val guidance = when {
            !isFavorite -> ". DMs over Nostr will pause unless you both favorite again."
            weFavoriteThem -> " — mutual! You can continue DMs via Nostr when out of mesh."
            else -> " — favorite back to continue DMs later."
        }
        return "$peerName $action you$guidance"
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false
        other as FavoriteControlMessage
        if (isFavorite != other.isFavorite) return false
        if (npub != other.npub) return false
        if (!nullableContentEquals(noisePublicKey, other.noisePublicKey)) return false
        if (!nullableContentEquals(signingPublicKey, other.signingPublicKey)) return false
        if (!nullableContentEquals(bindingSignature, other.bindingSignature)) return false
        if (!nullableContentEquals(ed25519BindingSignature, other.ed25519BindingSignature)) return false
        if (rawNpubToken != other.rawNpubToken) return false
        if (isRouteRefresh != other.isRouteRefresh) return false
        return true
    }

    override fun hashCode(): Int {
        var result = isFavorite.hashCode()
        result = 31 * result + (npub?.hashCode() ?: 0)
        result = 31 * result + (noisePublicKey?.contentHashCode() ?: 0)
        result = 31 * result + (signingPublicKey?.contentHashCode() ?: 0)
        result = 31 * result + (bindingSignature?.contentHashCode() ?: 0)
        result = 31 * result + (ed25519BindingSignature?.contentHashCode() ?: 0)
        result = 31 * result + (rawNpubToken?.hashCode() ?: 0)
        result = 31 * result + isRouteRefresh.hashCode()
        return result
    }

    companion object {
        fun isControlContent(content: String): Boolean = nostrIsFavoriteControlContent(content)

        fun parse(content: String): FavoriteControlMessage? =
            nostrParseFavoriteControl(content)?.let { parsed ->
                FavoriteControlMessage(
                    isFavorite = parsed.isFavorite,
                    npub = parsed.npub,
                    noisePublicKey = parsed.noisePublicKey,
                    signingPublicKey = parsed.signingPublicKey,
                    bindingSignature = parsed.bindingSignature,
                    ed25519BindingSignature = parsed.ed25519BindingSignature,
                    rawNpubToken = parsed.rawNpubToken,
                    isRouteRefresh = parsed.isRouteRefresh
                )
            }

        fun encode(isFavorite: Boolean, npub: String?): String =
            nostrEncodeFavoriteControl(isFavorite, npub)

        /**
         * Encode a Schnorr-signed `[FAVORITED]:<npub>:<noise>:<sign>:<sig>[:ed25519=<ed>][:route-refresh-v1]`
         * payload via `bitchat-core`. Without [ed25519BindingSignature] and [routeRefresh] == false,
         * the payload is 250 UTF-8 bytes and fits inside a legacy BLE `0x01` TLV (accepted by iOS).
         */
        fun encodeSigned(
            nostrPrivateKeyHex: String,
            nostrNpub: String,
            noisePublicKey: ByteArray,
            signingPublicKey: ByteArray,
            ed25519BindingSignature: ByteArray? = null,
            routeRefresh: Boolean = false
        ): String? = try {
            val privBytes = hexToBytes32(nostrPrivateKeyHex) ?: return null
            val bindingSig = nostrFriendInviteSignBinding(privBytes, noisePublicKey, signingPublicKey)
            privBytes.fill(0)
            nostrEncodeSignedFavoriteControl(
                nostrNpub = nostrNpub,
                noisePublicKey = noisePublicKey,
                signingPublicKey = signingPublicKey,
                bindingSignature = bindingSig,
                ed25519BindingSignature = ed25519BindingSignature,
                routeRefresh = routeRefresh
            )
        } catch (_: Exception) {
            null
        }

        private fun hexToBytes32(hex: String): ByteArray? {
            val clean = hex.trim().lowercase()
            if (clean.length != 64) return null
            val out = ByteArray(32)
            for (i in 0 until 32) {
                val hi = Character.digit(clean[i * 2], 16)
                val lo = Character.digit(clean[i * 2 + 1], 16)
                if (hi < 0 || lo < 0) return null
                out[i] = ((hi shl 4) or lo).toByte()
            }
            return out
        }

        private fun nullableContentEquals(a: ByteArray?, b: ByteArray?): Boolean = when {
            a === b -> true
            a == null || b == null -> false
            else -> a.contentEquals(b)
        }
    }
}

/** Shared `FriendInvite` URL/QR codec delegated to `bitchat-core`. */
object FriendInviteCodec {
    fun createSigned(
        nickname: String,
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
        nostrPrivateKeyHex: String,
        ed25519SigningSeed: ByteArray? = null
    ): FriendInviteRecord? = try {
        nostrFriendInviteCreateSigned(
            nickname = nickname,
            noisePublicKey = noisePublicKey,
            signingPublicKey = signingPublicKey,
            nostrPrivateKeyHex = nostrPrivateKeyHex,
            ed25519SigningSeed = ed25519SigningSeed
        )
    } catch (_: Exception) {
        null
    }

    fun toUniversalUrl(invite: FriendInviteRecord, useFragment: Boolean = true): String? = try {
        nostrFriendInviteToUniversalUrl(invite, useFragment)
    } catch (_: Exception) {
        null
    }

    fun toDeepLinkUrl(invite: FriendInviteRecord): String? = try {
        nostrFriendInviteToDeepLinkUrl(invite)
    } catch (_: Exception) {
        null
    }

    fun toFavoriteAcceptancePayload(
        invite: FriendInviteRecord,
        includeEd25519: Boolean = false,
        routeRefresh: Boolean = false
    ): String? = try {
        nostrFriendInviteToFavoriteAcceptancePayload(invite, includeEd25519, routeRefresh)
    } catch (_: Exception) {
        null
    }

    fun parseFromText(input: String): FriendInviteRecord? = nostrFriendInviteParseFromText(input)
}
