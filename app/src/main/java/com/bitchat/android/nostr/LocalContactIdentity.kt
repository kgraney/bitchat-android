package com.bitchat.android.nostr

import android.content.Context
import com.bitchat.android.favorites.FavoritesPersistenceService
import com.bitchat.android.groups.GroupRuntime
import com.bitchat.android.service.MeshServiceHolder
import com.bitchat.android.services.AppStateStore
import com.bitchat.android.services.ContactDirectory
import com.bitchat.android.services.ContactIdentityResolver

/**
 * What this device already knows about the owner of a Noise key. Anyone can sign a Nostr message
 * that names someone else's Noise key, so `bitchat-core` needs this to refuse binding a stranger's
 * npub to a person we know. Mirrors iOS `isNoiseKeyLocallyKnown` and its signing key checks.
 */
data class LocalContactIdentity(
    /** We met the owner of the key, whether or not we have a Nostr route to them. */
    val isKnown: Boolean,
    /** Ed25519 key from their announcement. */
    val pinnedSigningKey: ByteArray? = null,
    /** Ed25519 key they proved inside a Noise session. */
    val authenticatedSigningKey: ByteArray? = null,
    /** False while something that could make the key known is still loading. */
    val storesLoaded: Boolean = true
) {
    companion object {
        fun lookup(context: Context, noisePublicKey: ByteArray): LocalContactIdentity {
            val fingerprint = ContactIdentityResolver.fingerprintHex(noisePublicKey).lowercase()
            val peerID = ContactIdentityResolver.peerIdForNoiseKey(noisePublicKey)
            val noiseKeyHex = ContactIdentityResolver.noiseKeyHex(noisePublicKey)
            val livePeer = MeshServiceHolder.unifiedMeshService?.getPeerInfo(peerID)
                ?.takeIf { it.noisePublicKey?.contentEquals(noisePublicKey) == true }

            var authenticatedSigningKey: ByteArray? = null
            // An unreadable identity store counts as knowing the key, so that nothing gets bound.
            val isInIdentityStore = runCatching {
                val identities = ContactDirectory.identityManagerProvider(context)
                authenticatedSigningKey = identities.getAuthenticatedSigningKey(fingerprint)
                authenticatedSigningKey != null ||
                    identities.isVerifiedFingerprint(fingerprint) ||
                    identities.getCachedPeerFingerprint(peerID).equals(fingerprint, ignoreCase = true) ||
                    identities.getCachedNoiseFingerprint(noiseKeyHex) != null
            }.getOrDefault(true)

            val groups = GroupRuntime.tryGetInstance()
            val conversationIDs = setOf(
                ContactIdentityResolver.contactConversationIdForNoiseKey(noisePublicKey),
                peerID,
                noiseKeyHex
            )
            val isKnown = isInIdentityStore ||
                livePeer != null ||
                FavoritesPersistenceService.shared.getFavoriteStatus(noisePublicKey) != null ||
                AppStateStore.privateMessages.value.keys.any { it in conversationIDs } ||
                groups?.groups?.value.orEmpty().any { group ->
                    group.members.any { it.fingerprint.equals(fingerprint, ignoreCase = true) }
                }
            return LocalContactIdentity(
                isKnown = isKnown,
                pinnedSigningKey = livePeer?.signingPublicKey,
                authenticatedSigningKey = authenticatedSigningKey,
                storesLoaded = groups?.isReady != false
            )
        }
    }
}
