package com.bitchat.android.model

import com.bitchat.core.nicknameCleanPeer
import com.bitchat.core.nicknameOrAnonymous

/**
 * Names other people chose for themselves. Cleaning and anonymous fallbacks are delegated
 * to `bitchat-core` for exact iOS/Android Unicode parity.
 */
object PeerNickname {
    /** [raw] without surrounding whitespace, or null if there would be nothing to see. */
    fun clean(raw: String?): String? = nicknameCleanPeer(raw)

    /** The name to use for a peer, made up from their ID if they gave none, as iOS does. */
    fun orAnonymous(raw: String?, peerID: String): String = nicknameOrAnonymous(raw, peerID)
}
