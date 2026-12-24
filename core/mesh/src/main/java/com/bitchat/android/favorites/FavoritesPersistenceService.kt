package com.bitchat.android.favorites

import android.content.Context
import android.util.Log
import androidx.annotation.VisibleForTesting
import com.bitchat.android.services.AppStateStore
import com.bitchat.android.identity.SecureIdentityStateManager
import com.bitchat.android.services.ContactIdentityResolver
import com.bitchat.core.FavoriteRelationshipRecord
import com.bitchat.core.FavoritesStore as CoreFavoritesStore
import com.bitchat.core.NostrPeerRouteRecord
import com.bitchat.core.NostrPeerRouteStore as CoreNostrPeerRouteStore
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import java.util.*

/**
 * Bridging Noise and Nostr favorites
 */
data class FavoriteRelationship(
    val peerNoisePublicKey: ByteArray,    // Noise static public key (32 bytes)
    val peerNostrPublicKey: String?,      // npub bech32 string
    val peerNickname: String,
    val isFavorite: Boolean,              // We favorited them
    val theyFavoritedUs: Boolean,         // They favorited us
    val favoritedAt: Date,
    val lastUpdated: Date
) {
    val isMutual: Boolean get() = isFavorite && theyFavoritedUs

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as FavoriteRelationship

        if (!peerNoisePublicKey.contentEquals(other.peerNoisePublicKey)) return false
        if (peerNostrPublicKey != other.peerNostrPublicKey) return false
        if (peerNickname != other.peerNickname) return false
        if (isFavorite != other.isFavorite) return false
        if (theyFavoritedUs != other.theyFavoritedUs) return false

        return true
    }

    override fun hashCode(): Int {
        var result = peerNoisePublicKey.contentHashCode()
        result = 31 * result + (peerNostrPublicKey?.hashCode() ?: 0)
        result = 31 * result + peerNickname.hashCode()
        result = 31 * result + isFavorite.hashCode()
        result = 31 * result + theyFavoritedUs.hashCode()
        return result
    }
}

/** Whether learning [theyFavoritedUs] would change what we know about the peer. */
internal fun FavoriteRelationship?.changesPeerFavoritedUs(theyFavoritedUs: Boolean): Boolean =
    (this?.theyFavoritedUs ?: false) != theyFavoritedUs

internal fun FavoriteRelationship?.withPeerFavoritedUs(
    noisePublicKey: ByteArray,
    theyFavoritedUs: Boolean,
    now: Date = Date()
): FavoriteRelationship {
    return this?.copy(
        theyFavoritedUs = theyFavoritedUs,
        lastUpdated = now
    ) ?: FavoriteRelationship(
        peerNoisePublicKey = noisePublicKey,
        peerNostrPublicKey = null,
        peerNickname = "Unknown",
        isFavorite = false,
        theyFavoritedUs = theyFavoritedUs,
        favoritedAt = now,
        lastUpdated = now
    )
}

interface FavoritesChangeListener {
    fun onFavoriteChanged(noiseKeyHex: String)
    fun onAllCleared()
}

/**
 * Manages favorites with Noise↔Nostr mapping
 * Singleton pattern matching iOS implementation.
 */
class FavoritesPersistenceService private constructor(
    private val stateManager: SecureIdentityStateManager
) {
    private constructor(context: Context) : this(SecureIdentityStateManager(context))

    companion object {
        private const val TAG = "FavoritesPersistenceService"
        private const val FAVORITES_KEY = "favorite_relationships"            // noiseHex -> relationship
        private const val PEERID_INDEX_KEY = "favorite_peerid_index"         // peerID(16-hex) -> npub

        @Volatile
        private var INSTANCE: FavoritesPersistenceService? = null

        val shared: FavoritesPersistenceService
            get() = INSTANCE ?: throw IllegalStateException("FavoritesPersistenceService not initialized")

        fun initialize(context: Context) {
            if (INSTANCE == null) {
                synchronized(this) {
                    if (INSTANCE == null) {
                        INSTANCE = FavoritesPersistenceService(context.applicationContext)
                    }
                }
            }
        }

        @VisibleForTesting
        fun initializeForTesting(stateManager: SecureIdentityStateManager) {
            synchronized(this) {
                INSTANCE = FavoritesPersistenceService(stateManager)
            }
        }

        @VisibleForTesting
        fun resetForTesting() {
            synchronized(this) {
                INSTANCE = null
            }
        }
    }

    private val gson = Gson()
    private val dataLock = Any()
    private val coreStore = CoreFavoritesStore()
    private val routeStore = CoreNostrPeerRouteStore(256u)
    private val peerIdIndex = mutableMapOf<String, String>() // peerID (lowercase 16-hex) -> npub
    private val listeners = mutableListOf<FavoritesChangeListener>()

    init {
        synchronized(dataLock) {
            loadFavoritesLocked()
            loadPeerIdIndexLocked()
        }
    }

    /** Get favorite status for Noise public key */
    fun getFavoriteStatus(noisePublicKey: ByteArray): FavoriteRelationship? {
        if (noisePublicKey.size != 32) return null
        return synchronized(dataLock) { getRelationshipLocked(noisePublicKey) }
    }

    /** Get favorite status for a mesh peer ID or full Noise public key hex. */
    fun getFavoriteStatus(peerID: String): FavoriteRelationship? = synchronized(dataLock) {
        getFavoriteStatusLocked(peerID)
    }

    private fun getRelationshipLocked(noisePublicKey: ByteArray): FavoriteRelationship? {
        if (noisePublicKey.size != 32) return null
        coreStore.get(noisePublicKey)?.let { return it.toAndroid() }
        return routeStore.routeForNoiseKey(noisePublicKey)?.toRouteOnlyRelationship()
    }

    private fun getFavoriteStatusLocked(peerID: String): FavoriteRelationship? {
        val pid = peerID.trim().lowercase()

        if (ContactIdentityResolver.isNoiseKeyHex(pid)) {
            val bytes = ContactIdentityResolver.bytesFromHex(pid) ?: return null
            return getRelationshipLocked(bytes)
        }

        ContactIdentityResolver.fingerprintFromContactConversationId(pid)?.let { fingerprint ->
            return allRelationshipsLocked().firstOrNull { relationship ->
                ContactIdentityResolver.fingerprintHex(relationship.peerNoisePublicKey)
                    .equals(fingerprint, ignoreCase = true)
            }
        }

        if (ContactIdentityResolver.isMeshPeerId(pid)) {
            peerIdIndex[pid]?.let { indexedNpub ->
                findNoiseKeyLocked(indexedNpub)?.let { noiseKey ->
                    return getRelationshipLocked(noiseKey)
                }
            }
            coreStore.findByShortPeerId(pid)?.let { return it.toAndroid() }
            routeStore.routeForShortPeerId(pid)?.let { return it.toRouteOnlyRelationship() }
            return allRelationshipsLocked().firstOrNull { relationship ->
                ContactIdentityResolver.peerIdForNoiseKey(relationship.peerNoisePublicKey) == pid
            }
        }

        return null
    }

    /**
     * Update Nostr public key for a peer (indexed by Noise key). Pass [authenticatedOverNoise] false
     * for a key learned over Nostr: it then never replaces a different key we already have.
     */
    fun updateNostrPublicKey(
        noisePublicKey: ByteArray,
        nostrPubkey: String,
        authenticatedOverNoise: Boolean = true
    ) {
        if (noisePublicKey.size != 32) return
        val keyHex = ContactIdentityResolver.noiseKeyHex(noisePublicKey)
        val targetHex = ContactIdentityResolver.nostrPubkeyHex(nostrPubkey) ?: return
        val normalizedNpub = ContactIdentityResolver.npubFromHex(targetHex) ?: return
        val nowMs = System.currentTimeMillis()
        val updated = synchronized(dataLock) {
            val existingOwner = findNoiseKeyLocked(targetHex)
            if (existingOwner != null && !existingOwner.contentEquals(noisePublicKey)) {
                Log.w(TAG, "Refusing to rebind npub already owned by another Noise key")
                return@synchronized false
            }
            val storedHex = getRelationshipLocked(noisePublicKey)?.peerNostrPublicKey
                ?.let(ContactIdentityResolver::nostrPubkeyHex)
            if (!authenticatedOverNoise && storedHex != null && !storedHex.equals(targetHex, ignoreCase = true)) {
                Log.w(TAG, "Refusing to replace a stored npub from an unauthenticated channel")
                return@synchronized false
            }
            val nickname = coreStore.get(noisePublicKey)?.peerNickname
                ?: routeStore.routeForNoiseKey(noisePublicKey)?.peerNickname
                ?: "Unknown"
            coreStore.updateNostrPublicKey(noisePublicKey, normalizedNpub, nowMs)
            routeStore.upsert(
                peerNoisePublicKey = noisePublicKey,
                nostrPubkeyOrNpub = normalizedNpub,
                peerNickname = nickname,
                nowMs = nowMs,
                authenticatedOverNoise = authenticatedOverNoise
            )
            saveFavoritesLocked()
            true
        }
        if (!updated) return
        notifyChanged(keyHex)
        Log.d(TAG, "Updated Nostr pubkey association for ${keyHex.take(16)}...")
    }


    /** Update Nostr pubkey for a specific mesh peerID. */
    fun updateNostrPublicKeyForPeerID(peerID: String, nostrPubkey: String) {
        val pid = peerID.trim().lowercase()
        val normalizedNpub = ContactIdentityResolver.nostrPubkeyHex(nostrPubkey)
            ?.let { ContactIdentityResolver.npubFromHex(it) }
            ?: nostrPubkey
        if (ContactIdentityResolver.isMeshPeerId(pid)) {
            synchronized(dataLock) {
                peerIdIndex[pid] = normalizedNpub
                savePeerIdIndexLocked()
            }
            notifyChanged(pid)
            Log.d(TAG, "Indexed npub for peerID ${pid.take(8)}…")
        } else {
            Log.w(TAG, "updateNostrPublicKeyForPeerID called with non-16hex peerID: $peerID")
        }
    }


    /** Resolve Nostr pubkey via current peerID mapping or stored Noise identity. */
    fun findNostrPubkeyForPeerID(peerID: String): String? {
        val pid = peerID.trim().lowercase()
        return synchronized(dataLock) {
            peerIdIndex[pid] ?: getFavoriteStatusLocked(pid)?.peerNostrPublicKey
        }
    }

    /** Resolve mesh peerID for a given Nostr pubkey (npub or hex). */
    fun findPeerIDForNostrPubkey(nostrPubkey: String): String? {
        val targetHex = ContactIdentityResolver.nostrPubkeyHex(nostrPubkey) ?: return null

        return synchronized(dataLock) {
            peerIdIndex.entries.firstOrNull { (_, stored) ->
                ContactIdentityResolver.nostrPubkeyHex(stored) == targetHex
            }?.let { return@synchronized it.key }

            findNoiseKeyLocked(targetHex)?.let { noiseKey ->
                return@synchronized ContactIdentityResolver.peerIdForNoiseKey(noiseKey)
            }

            null
        }
    }

    /** Update favorite status via `bitchat-core` `FavoritesStore`. */
    fun updateFavoriteStatus(noisePublicKey: ByteArray, nickname: String, isFavorite: Boolean) {
        if (noisePublicKey.size != 32) return
        val keyHex = ContactIdentityResolver.noiseKeyHex(noisePublicKey)
        val nowMs = System.currentTimeMillis()

        synchronized(dataLock) {
            val existingNpub = findNostrPubkeyLocked(noisePublicKey)
            if (isFavorite) {
                coreStore.addFavorite(noisePublicKey, nickname, existingNpub, nowMs)
            } else {
                val previous = coreStore.removeFavorite(noisePublicKey, nowMs)
                val retainedNpub = previous?.peerNostrPublicKey ?: existingNpub
                if (retainedNpub != null) {
                    routeStore.upsert(
                        peerNoisePublicKey = noisePublicKey,
                        nostrPubkeyOrNpub = retainedNpub,
                        peerNickname = nickname,
                        nowMs = nowMs,
                        authenticatedOverNoise = true
                    )
                }
            }
            saveFavoritesLocked()
        }
        notifyChanged(keyHex)

        Log.d(TAG, "Updated favorite status for $nickname: $isFavorite")
    }

    /**
     * Records whether the peer favorites us via `bitchat-core` `FavoritesStore`. Returns false
     * when this repeats what we already knew, e.g. a re-sent or relay-replayed control message,
     * so callers can stay quiet.
     */
    fun updatePeerFavoritedUs(noisePublicKey: ByteArray, theyFavoritedUs: Boolean): Boolean {
        if (noisePublicKey.size != 32) return false
        val keyHex = ContactIdentityResolver.noiseKeyHex(noisePublicKey)
        val nowMs = System.currentTimeMillis()
        val changed = synchronized(dataLock) {
            val existingNpub = findNostrPubkeyLocked(noisePublicKey)
            val outcome = coreStore.updatePeerFavoritedUs(
                noisePublicKey = noisePublicKey,
                favorited = theyFavoritedUs,
                peerNickname = null,
                peerNostrPubkey = existingNpub,
                nowMs = nowMs
            )
            if (!outcome.stateChanged) return@synchronized false
            if (outcome.relationship == null && existingNpub != null) {
                routeStore.upsert(
                    peerNoisePublicKey = noisePublicKey,
                    nostrPubkeyOrNpub = existingNpub,
                    peerNickname = "Unknown",
                    nowMs = nowMs,
                    authenticatedOverNoise = true
                )
            }
            saveFavoritesLocked()
            true
        }
        if (!changed) return false
        notifyChanged(keyHex)

        Log.d(TAG, "Updated peer favorited us for ${keyHex.take(16)}...: $theyFavoritedUs")
        return true
    }

    fun getMutualFavorites(): List<FavoriteRelationship> =
        synchronized(dataLock) { coreStore.mutualFavorites().map { it.toAndroid() } }

    fun getOurFavorites(): List<FavoriteRelationship> =
        synchronized(dataLock) { coreStore.ourFavorites().map { it.toAndroid() } }

    fun getAllRelationships(): List<FavoriteRelationship> =
        synchronized(dataLock) { allRelationshipsLocked() }

    private fun allRelationshipsLocked(): List<FavoriteRelationship> {
        val byHex = LinkedHashMap<String, FavoriteRelationship>()
        for (rel in coreStore.all()) {
            val mapped = rel.toAndroid()
            byHex[ContactIdentityResolver.noiseKeyHex(mapped.peerNoisePublicKey)] = mapped
        }
        for (route in routeStore.all()) {
            val hex = ContactIdentityResolver.noiseKeyHex(route.peerNoisePublicKey)
            if (!byHex.containsKey(hex)) {
                byHex[hex] = route.toRouteOnlyRelationship()
            }
        }
        return byHex.values.toList()
    }

    /**
     * Silently removes any favorite relationship for [noisePublicKey] on peer block without
     * notifying the peer, preserving known Nostr route metadata in [routeStore] so blocklist
     * display and later unblock can still resolve associated Nostr pubkeys.
     */
    fun clearFavoriteOnBlock(noisePublicKey: ByteArray) {
        if (noisePublicKey.size != 32) return
        val keyHex = ContactIdentityResolver.noiseKeyHex(noisePublicKey)
        val removed = synchronized(dataLock) {
            val prev = coreStore.clearRelationship(noisePublicKey) ?: return@synchronized false
            val retainedNpub = prev.peerNostrPublicKey
            if (retainedNpub != null) {
                routeStore.upsert(
                    peerNoisePublicKey = noisePublicKey,
                    nostrPubkeyOrNpub = retainedNpub,
                    peerNickname = prev.peerNickname,
                    nowMs = System.currentTimeMillis(),
                    authenticatedOverNoise = true
                )
            }
            saveFavoritesLocked()
            true
        }
        if (removed) {
            notifyChanged(keyHex)
        }
    }

    fun clearAllFavorites() {
        synchronized(dataLock) {
            coreStore.clearAll()
            routeStore.clear()
            saveFavoritesLocked()
            peerIdIndex.clear()
            savePeerIdIndexLocked()
        }
        Log.i(TAG, "Cleared all favorites")
        notifyAllCleared()
    }

    /** Find Noise key by Nostr pubkey */
    fun findNoiseKey(forNostrPubkey: String): ByteArray? = synchronized(dataLock) {
        findNoiseKeyLocked(forNostrPubkey)
    }

    private fun findNoiseKeyLocked(forNostrPubkey: String): ByteArray? {
        coreStore.findByNostrPubkey(forNostrPubkey)?.let { return it.peerNoisePublicKey }
        return routeStore.routeForNostrPubkey(forNostrPubkey)?.peerNoisePublicKey
    }

    /** Find Nostr pubkey by Noise key */
    fun findNostrPubkey(forNoiseKey: ByteArray): String? {
        if (forNoiseKey.size != 32) return null
        return synchronized(dataLock) { findNostrPubkeyLocked(forNoiseKey) }
    }

    private fun findNostrPubkeyLocked(forNoiseKey: ByteArray): String? {
        if (forNoiseKey.size != 32) return null
        coreStore.get(forNoiseKey)?.peerNostrPublicKey?.let { return it }
        return routeStore.routeForNoiseKey(forNoiseKey)?.nostrPubkeyHex
            ?.let { ContactIdentityResolver.npubFromHex(it) }
    }

    // MARK: - Persistence

    private fun loadFavoritesLocked() {
        try {
            val favoritesJson = stateManager.getSecureValue(FAVORITES_KEY)
            if (favoritesJson != null) {
                val type = object : TypeToken<Map<String, FavoriteRelationshipData>>() {}.type
                val data: Map<String, FavoriteRelationshipData> = gson.fromJson(favoritesJson, type)

                coreStore.clearAll()
                routeStore.clear()
                data.values.forEach { relationshipData ->
                    val rel = relationshipData.toFavoriteRelationship()
                    if (rel.peerNoisePublicKey.size != 32) return@forEach
                    val ts = rel.lastUpdated.time
                    if (rel.isFavorite && rel.theyFavoritedUs) {
                        coreStore.establishMutualFavorite(
                            rel.peerNoisePublicKey,
                            rel.peerNickname,
                            rel.peerNostrPublicKey,
                            ts
                        )
                    } else if (rel.isFavorite) {
                        coreStore.addFavorite(
                            rel.peerNoisePublicKey,
                            rel.peerNickname,
                            rel.peerNostrPublicKey,
                            ts
                        )
                    } else if (rel.theyFavoritedUs) {
                        coreStore.updatePeerFavoritedUs(
                            rel.peerNoisePublicKey,
                            true,
                            rel.peerNickname,
                            rel.peerNostrPublicKey,
                            ts
                        )
                    }
                    rel.peerNostrPublicKey?.let { npub ->
                        routeStore.upsert(
                            peerNoisePublicKey = rel.peerNoisePublicKey,
                            nostrPubkeyOrNpub = npub,
                            peerNickname = rel.peerNickname,
                            nowMs = ts,
                            authenticatedOverNoise = true
                        )
                    }
                }
                Log.d(TAG, "Loaded ${coreStore.len()} favorite relationships and ${routeStore.len()} routes")
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load favorites: ${e.message}")
        }
    }

    private fun saveFavoritesLocked() {
        try {
            val data = LinkedHashMap<String, FavoriteRelationshipData>()
            for (relationship in allRelationshipsLocked()) {
                val keyHex = ContactIdentityResolver.noiseKeyHex(relationship.peerNoisePublicKey)
                data[keyHex] = FavoriteRelationshipData.fromFavoriteRelationship(relationship)
            }
            val favoritesJson = gson.toJson(data)
            stateManager.storeSecureValue(FAVORITES_KEY, favoritesJson)
            Log.d(TAG, "Saved ${data.size} favorite relationships")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to save favorites: ${e.message}")
        }
    }

    private fun FavoriteRelationshipRecord.toAndroid(): FavoriteRelationship = FavoriteRelationship(
        peerNoisePublicKey = peerNoisePublicKey,
        peerNostrPublicKey = peerNostrPublicKey,
        peerNickname = peerNickname,
        isFavorite = isFavorite,
        theyFavoritedUs = theyFavoritedUs,
        favoritedAt = Date(favoritedAtMs),
        lastUpdated = Date(lastUpdatedMs)
    )

    private fun NostrPeerRouteRecord.toRouteOnlyRelationship(): FavoriteRelationship = FavoriteRelationship(
        peerNoisePublicKey = peerNoisePublicKey,
        peerNostrPublicKey = ContactIdentityResolver.npubFromHex(nostrPubkeyHex),
        peerNickname = peerNickname,
        isFavorite = false,
        theyFavoritedUs = false,
        favoritedAt = Date(updatedAtMs),
        lastUpdated = Date(updatedAtMs)
    )

    private fun loadPeerIdIndexLocked() {
        try {
            val json = stateManager.getSecureValue(PEERID_INDEX_KEY)
            if (json != null) {
                val type = object : TypeToken<Map<String, String>>() {}.type
                val data: Map<String, String> = gson.fromJson(json, type)
                peerIdIndex.clear()
                data.forEach { (peerID, npub) ->
                    val normalizedPeerID = peerID.lowercase()
                    if (ContactIdentityResolver.isMeshPeerId(normalizedPeerID)) {
                        peerIdIndex[normalizedPeerID] = npub
                    }
                }
                Log.d(TAG, "Loaded ${peerIdIndex.size} peerID→npub mappings")
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load peerID index: ${e.message}")
        }
    }

    private fun savePeerIdIndexLocked() {
        try {
            val json = gson.toJson(peerIdIndex)
            stateManager.storeSecureValue(PEERID_INDEX_KEY, json)
            Log.d(TAG, "Saved ${peerIdIndex.size} peerID→npub mappings")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to save peerID index: ${e.message}")
        }
    }

    // MARK: - Listeners
    fun addListener(listener: FavoritesChangeListener) {
        synchronized(listeners) { if (!listeners.contains(listener)) listeners.add(listener) }
    }
    fun removeListener(listener: FavoritesChangeListener) {
        synchronized(listeners) { listeners.remove(listener) }
    }
    private fun notifyChanged(noiseKeyHex: String) {
        runCatching { AppStateStore.canonicalizePrivateChats() }
        val snapshot = synchronized(listeners) { listeners.toList() }
        snapshot.forEach { runCatching { it.onFavoriteChanged(noiseKeyHex) } }
    }
    private fun notifyAllCleared() {
        val snapshot = synchronized(listeners) { listeners.toList() }
        snapshot.forEach { runCatching { it.onAllCleared() } }
    }
}

/** Serializable data for JSON storage */
private data class FavoriteRelationshipData(
    val peerNoisePublicKeyHex: String,
    val peerNostrPublicKey: String?,
    val peerNickname: String,
    val isFavorite: Boolean,
    val theyFavoritedUs: Boolean,
    val favoritedAt: Long,
    val lastUpdated: Long
) {
    companion object {
        fun fromFavoriteRelationship(relationship: FavoriteRelationship): FavoriteRelationshipData {
            return FavoriteRelationshipData(
                peerNoisePublicKeyHex = ContactIdentityResolver.noiseKeyHex(relationship.peerNoisePublicKey),
                peerNostrPublicKey = relationship.peerNostrPublicKey,
                peerNickname = relationship.peerNickname,
                isFavorite = relationship.isFavorite,
                theyFavoritedUs = relationship.theyFavoritedUs,
                favoritedAt = relationship.favoritedAt.time,
                lastUpdated = relationship.lastUpdated.time
            )
        }
    }

    fun toFavoriteRelationship(): FavoriteRelationship {
        val noiseKeyBytes = ContactIdentityResolver.bytesFromHex(peerNoisePublicKeyHex) ?: ByteArray(0)
        return FavoriteRelationship(
            peerNoisePublicKey = noiseKeyBytes,
            peerNostrPublicKey = peerNostrPublicKey,
            peerNickname = peerNickname,
            isFavorite = isFavorite,
            theyFavoritedUs = theyFavoritedUs,
            favoritedAt = Date(favoritedAt),
            lastUpdated = Date(lastUpdated)
        )
    }
}
