package com.bitchat.android.ui

import com.bitchat.android.model.BitchatMessage
import com.bitchat.core.contactFingerprintFromConversationId
import com.bitchat.core.contactIsConversationId
import com.bitchat.core.contactIsMeshPeerId
import com.bitchat.core.contactIsNoiseKeyHex
import com.bitchat.core.contactIsNostrAlias
import com.bitchat.core.contactPeerIdForNoiseKeyHex
import java.util.Locale

/**
 * Canonical, presentation-neutral identity used to derive a peer hue.
 *
 * Callers cannot construct arbitrary color seeds. Every identity is normalized and namespaced
 * here so the same mesh or Nostr user resolves to the same color on every surface.
 */
@JvmInline
value class PeerIdentity private constructor(val stableKey: String) {
    companion object {
        private const val SHORT_ID_LENGTH = 16

        /**
         * A mesh user, by any ID the app holds for them: the 16-character peer ID, a saved
         * contact's conversation ID (`contact_<fingerprint>`) or their Noise public key. All of
         * them lead to the peer ID, which is what chat messages carry.
         */
        fun mesh(peerID: String): PeerIdentity {
            val id = normalize(peerID)
            val contactFp = contactFingerprintFromConversationId(id)
            if (contactFp != null) {
                return fingerprint(contactFp)
            }
            if (contactIsNoiseKeyHex(id)) {
                val shortPeerId = contactPeerIdForNoiseKeyHex(id) ?: id.take(SHORT_ID_LENGTH)
                return PeerIdentity("noise:$shortPeerId")
            }
            return PeerIdentity("noise:$id")
        }

        /** A mesh user known by the fingerprint of their Noise key, whose start is the peer ID. */
        fun fingerprint(fingerprint: String): PeerIdentity =
            PeerIdentity("noise:${normalize(fingerprint).take(SHORT_ID_LENGTH)}")

        /** True for the conversation ID of a saved mesh contact. */
        internal fun isContact(id: String): Boolean =
            contactIsConversationId(normalize(id))

        /**
         * Preserve the established geohash-chat color mapping while accepting a full public key.
         *
         * Older chat rendering hashed `nostr:nostr:<first 8 hex characters>`. Keeping that visual
         * key here avoids recoloring existing conversations; the important change is that every
         * surface now derives it from the same canonical Nostr identity.
         */
        fun nostr(pubkeyHex: String): PeerIdentity {
            val normalized = normalizeNostrIdentifier(pubkeyHex)
            return PeerIdentity("nostr:nostr:${normalized.take(8)}")
        }

        /**
         * Last-resort identity for legacy messages and mentions that carry no stable peer ID.
         */
        fun nickname(nickname: String): PeerIdentity =
            PeerIdentity(normalize(nickname))

        private fun normalize(value: String): String =
            value.trim().lowercase(Locale.ROOT)

        private fun normalizeNostrIdentifier(value: String): String {
            var normalized = normalize(value)
            while (normalized.startsWith("nostr:") || normalized.startsWith("nostr_")) {
                normalized = normalized.removePrefix("nostr:").removePrefix("nostr_")
            }
            return normalized
        }
    }
}

/**
 * Resolve the canonical identity attached to a rendered message.
 *
 * A saved mesh contact stays the same person when their message came over Nostr. Otherwise full
 * Nostr keys take precedence over routing aliases such as `nostr_abcd…`; aliases remain a
 * compatibility fallback for messages saved by older app versions.
 */
fun peerIdentityForMessage(message: BitchatMessage): PeerIdentity {
    message.senderPeerID?.takeIf(PeerIdentity::isContact)?.let { return PeerIdentity.mesh(it) }
    message.senderNostrPubkey?.takeIf { it.isNotBlank() }?.let {
        return PeerIdentity.nostr(it)
    }

    val senderPeerID = message.senderPeerID
    return when {
        senderPeerID != null && contactIsNostrAlias(senderPeerID.lowercase(Locale.ROOT)) -> {
            PeerIdentity.nostr(senderPeerID)
        }
        senderPeerID != null && (contactIsMeshPeerId(senderPeerID) || contactIsNoiseKeyHex(senderPeerID)) -> {
            PeerIdentity.mesh(senderPeerID)
        }
        else -> PeerIdentity.nickname(message.sender)
    }
}

/** Resolve the identity of the other person in a private conversation, the same as their messages. */
fun peerIdentityForConversation(conversationID: String, nostrPubkey: String?): PeerIdentity =
    when {
        PeerIdentity.isContact(conversationID) -> PeerIdentity.mesh(conversationID)
        !nostrPubkey.isNullOrBlank() -> PeerIdentity.nostr(nostrPubkey)
        else -> PeerIdentity.mesh(conversationID)
    }
