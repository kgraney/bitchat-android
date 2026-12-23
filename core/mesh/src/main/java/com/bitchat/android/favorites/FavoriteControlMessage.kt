package com.bitchat.android.favorites

import com.bitchat.core.nostrEncodeFavoriteControl
import com.bitchat.core.nostrParseFavoriteControl

data class FavoriteControlMessage(
    val isFavorite: Boolean,
    val npub: String?
) {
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

    companion object {
        fun parse(content: String): FavoriteControlMessage? =
            nostrParseFavoriteControl(content)?.let { parsed ->
                FavoriteControlMessage(isFavorite = parsed.isFavorite, npub = parsed.npub)
            }

        fun encode(isFavorite: Boolean, npub: String?): String =
            nostrEncodeFavoriteControl(isFavorite, npub)
    }
}
