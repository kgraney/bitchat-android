package com.bitchat.android.ui

import com.bitchat.android.model.BitchatMessage
import com.bitchat.core.contactIsConversationId
import com.bitchat.core.peerColorHueDegrees
import com.bitchat.core.peerIdentityFingerprintKey
import com.bitchat.core.peerIdentityForConversationKey
import com.bitchat.core.peerIdentityForMessageKey
import com.bitchat.core.peerIdentityMeshKey
import com.bitchat.core.peerIdentityNicknameKey
import com.bitchat.core.peerIdentityNostrKey
import java.util.Locale

/**
 * Canonical, presentation-neutral identity used to derive a peer hue, delegated to `bitchat-core`.
 *
 * Callers cannot construct arbitrary color seeds. Every identity is normalized and namespaced
 * here so the same mesh or Nostr user resolves to the same color on every surface.
 */
@JvmInline
value class PeerIdentity private constructor(val stableKey: String) {
    /** Stable peer hue in degrees derived by `bitchat-core` (djb2 + orange avoidance). */
    val hueDegrees: Float
        get() = peerColorHueDegrees(stableKey)

    companion object {
        internal fun fromStableKey(stableKey: String): PeerIdentity = PeerIdentity(stableKey)

        /**
         * A mesh user, by any ID the app holds for them: the 16-character peer ID, a saved
         * contact's conversation ID (`contact_<fingerprint>`) or their Noise public key. All of
         * them lead to the peer ID, which is what chat messages carry.
         */
        fun mesh(peerID: String): PeerIdentity = PeerIdentity(peerIdentityMeshKey(peerID))

        /** A mesh user known by the fingerprint of their Noise key, whose start is the peer ID. */
        fun fingerprint(fingerprint: String): PeerIdentity =
            PeerIdentity(peerIdentityFingerprintKey(fingerprint))

        /** True for the conversation ID of a saved mesh contact. */
        internal fun isContact(id: String): Boolean =
            contactIsConversationId(id.trim().lowercase(Locale.ROOT))

        /**
         * Preserve the established geohash-chat color mapping while accepting a full public key.
         */
        fun nostr(pubkeyHex: String): PeerIdentity = PeerIdentity(peerIdentityNostrKey(pubkeyHex))

        /**
         * Last-resort identity for legacy messages and mentions that carry no stable peer ID.
         */
        fun nickname(nickname: String): PeerIdentity =
            PeerIdentity(peerIdentityNicknameKey(nickname))
    }
}

/**
 * Resolve the canonical identity attached to a rendered message, delegated to `bitchat-core`.
 */
fun peerIdentityForMessage(message: BitchatMessage): PeerIdentity = PeerIdentity.fromStableKey(
    peerIdentityForMessageKey(
        sender = message.sender,
        senderPeerId = message.senderPeerID,
        senderNostrPubkey = message.senderNostrPubkey
    )
)

/** Resolve the identity of the other person in a private conversation, the same as their messages. */
fun peerIdentityForConversation(conversationID: String, nostrPubkey: String?): PeerIdentity =
    PeerIdentity.fromStableKey(
        peerIdentityForConversationKey(
            conversationId = conversationID,
            nostrPubkey = nostrPubkey
        )
    )
