package com.bitchat.android.services

import android.content.Context
import com.bitchat.android.favorites.FavoriteRelationship
import com.bitchat.android.favorites.FavoritesPersistenceService
import com.bitchat.android.identity.SecureIdentityStateManager
import com.bitchat.android.mesh.MeshService
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.nostr.GeohashAliasRegistry
import com.bitchat.core.ContactFavoriteBindingFfi
import com.bitchat.core.ContactLivePeerFfi
import com.bitchat.core.ContactResolutionSnapshotFfi
import com.bitchat.core.contactCanonicalConversationId
import com.bitchat.core.contactResolve
import com.bitchat.core.contactResolveDisplayName

object ContactDirectory {
    data class ContactResolution(
        val conversationID: String,
        val meshPeerID: String?,
        val noisePublicKey: ByteArray?,
        val nostrPubkey: String?,
        val displayName: String?,
        val isMutualFavorite: Boolean
    ) {
        val noiseKeyHex: String? get() = noisePublicKey?.let { ContactIdentityResolver.noiseKeyHex(it) }
    }

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var meshProvider: (() -> MeshService?)? = null

    @Volatile
    var identityManagerProvider: (Context) -> SecureIdentityStateManager =
        { SecureIdentityStateManager(it) }

    /**
     * Optional account-mailbox virtual alias resolver (`nostr_<16hex>` -> 64-hex pubkey).
     * Wired by the phone app to `NostrPeerInteropStore.shared::accountDmPubkey` so the Wear OS
     * shared build remains decoupled from phone-only Nostr interop storage.
     */
    @Volatile
    var accountDmPubkeyProvider: (String) -> String? = { null }

    fun initialize(context: Context, meshProvider: () -> MeshService?) {
        appContext = context.applicationContext
        this.meshProvider = meshProvider
    }

    fun isContactConversationID(value: String): Boolean =
        ContactIdentityResolver.isContactConversationId(value)

    fun canonicalConversationId(peerOrConversationID: String): String {
        val value = peerOrConversationID.trim()
        val snapshot = buildSnapshot(value, includeFullMeshScan = false)
        return contactCanonicalConversationId(value, snapshot)
    }

    fun resolve(peerOrConversationID: String): ContactResolution {
        val value = peerOrConversationID.trim()
        // Membership callbacks already supply a connected peer ID. Avoid scanning the entire mesh
        // (`getPeerNicknames`) when the caller already passed a connected mesh peer ID.
        val directConnected = ContactIdentityResolver.isMeshPeerId(value) && isMeshPeerConnected(value)
        val snapshot = buildSnapshot(value, includeFullMeshScan = !directConnected)
        val resolved = contactResolve(value, snapshot)
        val favorite = resolved.fingerprint?.let { findFavoriteByFingerprint(it) }
        val liveMeshPeerID = resolved.liveMeshPeerId
        val fallbackNostr = favorite?.peerNostrPublicKey
            ?: liveMeshPeerID?.let {
                runCatching {
                    FavoritesPersistenceService.shared.findNostrPubkeyForPeerID(it)
                }.getOrNull()
            }
            ?: resolved.nostrPubkeyHex

        return ContactResolution(
            conversationID = resolved.conversationId,
            meshPeerID = liveMeshPeerID,
            noisePublicKey = resolved.noisePublicKey,
            nostrPubkey = fallbackNostr,
            displayName = resolved.displayName ?: contactResolveDisplayName(
                liveNickname = liveMeshPeerID?.let { meshProvider?.invoke()?.getPeerInfo(it)?.nickname },
                favoriteNickname = favorite?.peerNickname,
                cachedFingerprintNickname = resolved.fingerprint?.let { cachedFingerprintNickname(it) }
            ),
            isMutualFavorite = resolved.isFavorite && resolved.theyFavoritedUs
        )
    }

    fun canonicalizePrivateChats(
        chats: Map<String, List<BitchatMessage>>
    ): Map<String, List<BitchatMessage>> {
        if (chats.isEmpty()) return chats

        val merged = linkedMapOf<String, MutableList<BitchatMessage>>()
        chats.forEach { (key, messages) ->
            val canonical = canonicalConversationId(key)
            val list = merged.getOrPut(canonical) { mutableListOf() }
            list.addAll(messages)
        }

        return merged.mapValues { (_, messages) ->
            PrivateMessageArrivalOrder.order(messages.distinctBy { it.id })
        }
    }

    fun aliasesForConversation(peerOrConversationID: String): Set<String> {
        val resolution = resolve(peerOrConversationID)
        val aliases = mutableSetOf<String>()
        aliases.add(peerOrConversationID)
        aliases.add(resolution.conversationID)
        resolution.meshPeerID?.let { aliases.add(it) }
        resolution.noiseKeyHex?.let { aliases.add(it) }
        // A location chat's key is a hash of the area and the pubkey, so the alias made from the
        // bare pubkey is a different conversation. Linking the two would merge or delete both.
        if (!ContactIdentityResolver.isNostrAlias(resolution.conversationID)) {
            resolution.nostrPubkey
                ?.let { ContactIdentityResolver.nostrAliasForPubkey(it) }
                ?.let { aliases.add(it) }
        }
        return aliases
    }

    /** The key behind the mesh ID of someone who left and with whom we never had a session. */
    fun noiseKeyOfAbsentPeer(peerID: String): ByteArray? =
        runCatching { meshProvider?.invoke()?.getHistoricalPeerInfo(peerID)?.noisePublicKey }.getOrNull()

    /**
     * Every ID this contact's private chat can be stored under, lowercase. A receipt from
     * [senderID] may only change messages in one of these chats.
     */
    fun receiptScopes(senderID: String): Set<String> {
        val value = senderID.trim()
        if (value.isEmpty()) return emptySet()
        val scopes = linkedSetOf(value)
        runCatching {
            scopes += aliasesForConversation(value)
            scopes += aliasesForConversation(canonicalConversationId(value))
        }
        // A chat may still be keyed by the mesh ID it started with.
        scopes += scopes.mapNotNull { scope ->
            if (ContactIdentityResolver.isNoiseKeyHex(scope)) {
                ContactIdentityResolver.peerIdForNoiseKeyHex(scope)
            } else {
                ContactIdentityResolver.fingerprintFromContactConversationId(scope)
                    ?.takeIf { it.length >= 16 }
                    ?.take(16)
            }
        }
        return scopes.mapTo(linkedSetOf()) { it.lowercase() }
    }

    fun isConversationInScopes(conversationID: String, scopes: Set<String>): Boolean =
        conversationID.lowercase() in scopes ||
            runCatching { canonicalConversationId(conversationID).lowercase() in scopes }.getOrDefault(false)

    private fun buildSnapshot(
        rawQuery: String,
        includeFullMeshScan: Boolean
    ): ContactResolutionSnapshotFfi {
        val favorites = runCatching {
            FavoritesPersistenceService.shared.getAllRelationships()
        }.getOrDefault(emptyList())

        val favBindings = favorites.map {
            ContactFavoriteBindingFfi(
                peerNoisePublicKey = it.peerNoisePublicKey,
                peerNostrPublicKey = it.peerNostrPublicKey,
                peerNickname = it.peerNickname,
                isFavorite = it.isFavorite,
                theyFavoritedUs = it.theyFavoritedUs
            )
        }

        val livePeers = mutableListOf<ContactLivePeerFfi>()
        val cachedNoiseKeys = mutableMapOf<String, ByteArray>()
        val mesh = meshProvider?.invoke()
        if (ContactIdentityResolver.isMeshPeerId(rawQuery)) {
            val info = runCatching { mesh?.getPeerInfo(rawQuery) }.getOrNull()
            if (info != null) {
                livePeers += ContactLivePeerFfi(
                    peerId = rawQuery,
                    noisePublicKey = info.noisePublicKey,
                    nickname = info.nickname,
                    isConnected = info.isConnected
                )
            }
            cachedNoiseKey(rawQuery)?.let { cachedNoiseKeys[rawQuery.lowercase()] = it }
        } else if (includeFullMeshScan && mesh != null) {
            val peerIDs = runCatching { mesh.getPeerNicknames().keys }.getOrDefault(emptySet())
            for (peerID in peerIDs) {
                val info = runCatching { mesh.getPeerInfo(peerID) }.getOrNull()
                if (info != null) {
                    livePeers += ContactLivePeerFfi(
                        peerId = peerID,
                        noisePublicKey = info.noisePublicKey,
                        nickname = info.nickname,
                        isConnected = info.isConnected
                    )
                }
                if (info?.noisePublicKey == null) {
                    cachedNoiseKey(peerID)?.let { cachedNoiseKeys[peerID.lowercase()] = it }
                }
            }
        }

        val accountAliases = mutableMapOf<String, String>()
        val geohashAliases = mutableMapOf<String, String>()
        if (ContactIdentityResolver.isNostrAlias(rawQuery)) {
            accountDmPubkeyProvider(rawQuery)?.let { accountAliases[rawQuery] = it }
            GeohashAliasRegistry.get(rawQuery)?.let { geohashAliases[rawQuery] = it }
        }

        val cachedNicknames = mutableMapOf<String, String>()
        val candidateFingerprints = buildSet {
            ContactIdentityResolver.fingerprintFromContactConversationId(rawQuery)?.let(::add)
            if (ContactIdentityResolver.isNoiseKeyHex(rawQuery)) {
                ContactIdentityResolver.bytesFromHex(rawQuery)
                    ?.let(ContactIdentityResolver::fingerprintHex)
                    ?.let(::add)
            }
            livePeers.firstOrNull()?.noisePublicKey
                ?.let(ContactIdentityResolver::fingerprintHex)
                ?.let(::add)
            cachedNoiseKeys.values.forEach { add(ContactIdentityResolver.fingerprintHex(it)) }
            favorites.forEach { add(ContactIdentityResolver.fingerprintHex(it.peerNoisePublicKey)) }
        }
        for (fp in candidateFingerprints) {
            cachedFingerprintNickname(fp)?.let { cachedNicknames[fp.lowercase()] = it }
        }

        return ContactResolutionSnapshotFfi(
            favorites = favBindings,
            livePeers = livePeers,
            cachedNoiseKeysByPeerId = cachedNoiseKeys,
            accountDmPubkeysByAlias = accountAliases,
            geohashPubkeysByAlias = geohashAliases,
            cachedFingerprintNicknames = cachedNicknames
        )
    }

    private fun cachedNoiseKey(peerID: String): ByteArray? {
        val context = appContext ?: return null
        return try {
            identityManagerProvider(context)
                .getCachedNoiseKey(peerID)
                ?.let { ContactIdentityResolver.bytesFromHex(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun cachedFingerprintNickname(fingerprint: String): String? {
        val context = appContext ?: return null
        return try {
            identityManagerProvider(context)
                .getCachedFingerprintNickname(fingerprint)
                ?.takeIf { it.isNotBlank() && !it.equals("Unknown", ignoreCase = true) }
        } catch (_: Exception) {
            null
        }
    }

    private fun findFavoriteByFingerprint(fingerprint: String): FavoriteRelationship? =
        try {
            FavoritesPersistenceService.shared.getAllRelationships().firstOrNull {
                ContactIdentityResolver.fingerprintHex(it.peerNoisePublicKey).equals(fingerprint, ignoreCase = true)
            }
        } catch (_: Exception) {
            null
        }

    private fun isMeshPeerConnected(peerID: String): Boolean =
        try {
            meshProvider?.invoke()?.getPeerInfo(peerID)?.isConnected == true
        } catch (_: Exception) {
            false
        }
}
