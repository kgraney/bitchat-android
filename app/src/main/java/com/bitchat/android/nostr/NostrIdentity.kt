package com.bitchat.android.nostr

import android.content.Context
import android.util.Log
import com.bitchat.android.favorites.FavoritesPersistenceService
import com.bitchat.android.identity.SecureIdentityStateManager
import com.bitchat.core.nostrDeriveBridgeIdentity
import com.bitchat.core.nostrDeriveGeohashIdentity
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * Manages Nostr identity (secp256k1 keypair) for NIP-17 private messaging
 * Compatible with iOS implementation
 */
data class NostrIdentity(
    val privateKeyHex: String,
    val publicKeyHex: String,
    val npub: String,
    val createdAt: Long
) {
    
    companion object {
        private const val TAG = "NostrIdentity"
        
        /**
         * Generate a new Nostr identity
         */
        fun generate(): NostrIdentity {
            val (privateKeyHex, publicKeyHex) = NostrCrypto.generateKeyPair()
            val npub = Bech32.encode("npub", publicKeyHex.hexToByteArray())
            
            Log.d(TAG, "Generated new Nostr identity: npub=$npub")
            
            return NostrIdentity(
                privateKeyHex = privateKeyHex,
                publicKeyHex = publicKeyHex,
                npub = npub,
                createdAt = System.currentTimeMillis()
            )
        }
        
        /**
         * Create from existing private key
         */
        fun fromPrivateKey(privateKeyHex: String): NostrIdentity {
            require(NostrCrypto.isValidPrivateKey(privateKeyHex)) { 
                "Invalid private key" 
            }
            
            val publicKeyHex = NostrCrypto.derivePublicKey(privateKeyHex)
            val npub = Bech32.encode("npub", publicKeyHex.hexToByteArray())
            
            return NostrIdentity(
                privateKeyHex = privateKeyHex,
                publicKeyHex = publicKeyHex,
                npub = npub,
                createdAt = System.currentTimeMillis()
            )
        }
        
        /**
         * Create from a deterministic seed (for demo purposes)
         */
        fun fromSeed(seed: String): NostrIdentity {
            // Hash the seed to create a private key
            val digest = MessageDigest.getInstance("SHA-256")
            val seedBytes = seed.toByteArray(Charsets.UTF_8)
            val privateKeyBytes = digest.digest(seedBytes)
            val privateKeyHex = privateKeyBytes.joinToString("") { "%02x".format(it) }
            
            return fromPrivateKey(privateKeyHex)
        }
    }
    
    /**
     * Sign a Nostr event
     */
    fun signEvent(event: NostrEvent): NostrEvent {
        return event.sign(privateKeyHex)
    }
    
    /**
     * Get short display format
     */
    fun getShortNpub(): String {
        return if (npub.length > 16) {
            "${npub.take(8)}...${npub.takeLast(8)}"
        } else {
            npub
        }
    }
}

/**
 * Bridge between Noise and Nostr identities
 * Manages persistent storage and per-geohash identity derivation
 */
object NostrIdentityBridge {
    private const val TAG = "NostrIdentityBridge"
    private const val NOSTR_PRIVATE_KEY = "nostr_private_key"
    private const val DEVICE_SEED_KEY = "nostr_device_seed"

    init {
        com.bitchat.android.geohash.LocationChannelManager.addLiveGeohashClearedListener { geohashes ->
            clearGeohashIdentityCache(geohashes)
        }
    }
    
    // Cache for derived geohash identities to avoid repeated crypto operations
    private val geohashIdentityCache = ConcurrentHashMap<String, NostrIdentity>()
    @Volatile
    private var cachedCurrentIdentity: NostrIdentity? = null
    // Read-write lock: concurrent cold lookups share readLock (no contention between lookups),
    // while panic wipe takes writeLock so wipe + cache clear is atomic against cold loads.
    private val identityLock = ReentrantReadWriteLock()
    private val currentIdentityInitLock = Any()
    private val deviceSeedInitLock = Any()

    /**
     * Lock-free lookup of an already-derived geohash identity (safe to call on the main thread).
     */
    fun getCachedIdentity(forGeohash: String): NostrIdentity? =
        geohashIdentityCache[forGeohash.lowercase()]

    /**
     * Get or create the current Nostr identity
     */
    fun getCurrentNostrIdentity(context: Context): NostrIdentity? {
        cachedCurrentIdentity?.let { return it }
        return identityLock.read {
            cachedCurrentIdentity?.let { return@read it }
            synchronized(currentIdentityInitLock) {
                cachedCurrentIdentity?.let { return@synchronized it }
                val stateManager = SecureIdentityStateManager(context)

                // Try to load existing Nostr private key
                val existingKey = loadNostrPrivateKey(stateManager)
                if (existingKey != null) {
                    return@synchronized try {
                        NostrIdentity.fromPrivateKey(existingKey).also { cachedCurrentIdentity = it }
                    } catch (e: Exception) {
                        Log.e(TAG, "Failed to create identity from stored key: ${e.message}")
                        null
                    }
                }

                // Generate new identity
                val newIdentity = NostrIdentity.generate()
                saveNostrPrivateKey(stateManager, newIdentity.privateKeyHex)
                cachedCurrentIdentity = newIdentity

                Log.i(TAG, "Created new Nostr identity: ${newIdentity.getShortNpub()}")
                newIdentity
            }
        }
    }

    /**
     * Derive a deterministic, unlinkable Nostr identity for a mesh-bridge rendezvous cell.
     * Delegated to shared Rust `bitchat-core` (`"bridge|" + cell.lowercase()`).
     */
    fun deriveBridgeIdentity(cell: String, context: Context): NostrIdentity {
        val cacheKey = "bridge|${cell.lowercase()}"
        geohashIdentityCache[cacheKey]?.let { return it }

        return identityLock.read {
            geohashIdentityCache[cacheKey]?.let { return@read it }

            val stateManager = SecureIdentityStateManager(context)
            val seed = getOrCreateDeviceSeed(stateManager)
            val kp = nostrDeriveBridgeIdentity(seed, cell)
            val npub = Bech32.encode("npub", kp.publicKeyHex.hexToByteArray())
            val identity = NostrIdentity(
                privateKeyHex = kp.privateKeyHex,
                publicKeyHex = kp.publicKeyHex,
                npub = npub,
                createdAt = System.currentTimeMillis()
            )
            geohashIdentityCache[cacheKey] = identity
            Log.d(TAG, "Derived bridge identity via bitchat-core")
            identity
        }
    }

    /**
     * Derive a deterministic, unlinkable Nostr identity for a given geohash via shared Rust
     * `bitchat-core` (`HMAC-SHA256(deviceSeed, lowercased_geohash || iteration_be32)` with
     * SHA-256 fallback, matching iOS).
     *
     * Cached for UI responsiveness.
     */
    fun deriveIdentity(forGeohash: String, context: Context): NostrIdentity {
        val cacheKey = forGeohash.lowercase()
        // Lock-free fast path on cache hit
        geohashIdentityCache[cacheKey]?.let { cachedIdentity ->
            return cachedIdentity
        }

        // Hold shared readLock so concurrent cold derivations never block one another,
        // while panic wipe (writeLock) remains strictly serialized against cold loads.
        return identityLock.read {
            geohashIdentityCache[cacheKey]?.let { return@read it }

            val stateManager = SecureIdentityStateManager(context)
            val seed = getOrCreateDeviceSeed(stateManager)
            val kp = nostrDeriveGeohashIdentity(seed, forGeohash)
            val npub = Bech32.encode("npub", kp.publicKeyHex.hexToByteArray())
            val identity = NostrIdentity(
                privateKeyHex = kp.privateKeyHex,
                publicKeyHex = kp.publicKeyHex,
                npub = npub,
                createdAt = System.currentTimeMillis()
            )
            geohashIdentityCache[cacheKey] = identity
            Log.d(TAG, "Derived geohash identity via bitchat-core")
            identity
        }
    }
    
    /**
     * Associate a Nostr identity with a Noise public key (for favorites)
     */
    fun associateNostrIdentity(nostrPubkey: String, noisePublicKey: ByteArray, context: Context) {
        FavoritesPersistenceService.initialize(context)
        FavoritesPersistenceService.shared.updateNostrPublicKey(noisePublicKey, nostrPubkey)
        Log.d(TAG, "Associated Nostr pubkey ${nostrPubkey.take(16)}... with Noise key")
    }
    
    /**
     * Get Nostr public key associated with a Noise public key
     */
    fun getNostrPublicKey(noisePublicKey: ByteArray, context: Context): String? {
        FavoritesPersistenceService.initialize(context)
        return FavoritesPersistenceService.shared.findNostrPubkey(noisePublicKey)
    }
    
    /**
     * Clear all Nostr identity data
     */
    /** Returns true only when the Nostr key and geohash seed were wiped from disk. */
    fun clearAllAssociations(context: Context): Boolean {
        val stateManager = SecureIdentityStateManager(context)

        // Hold exclusive writeLock across both cache invalidation and synchronous disk wipe so a
        // concurrent getCurrentNostrIdentity/deriveIdentity call cannot cache a key that the
        // wipe immediately deletes from storage.
        return identityLock.write {
            cachedCurrentIdentity = null
            geohashIdentityCache.clear()

            try {
                val cleared = stateManager.clearSecureValuesSynchronously(NOSTR_PRIVATE_KEY, DEVICE_SEED_KEY)
                if (cleared) {
                    Log.i(TAG, "Cleared all Nostr identity data and cache")
                } else {
                    Log.e(TAG, "Nostr identity wipe could not be committed")
                }
                cleared
            } catch (e: Exception) {
                Log.e(TAG, "Failed to clear Nostr data: ${e.message}")
                false
            }
        }
    }

    fun clearGeohashIdentityCache(geohashes: Collection<String>) {
        geohashes.forEach { geohashIdentityCache.remove(it.lowercase()) }
    }
    
    // MARK: - Private Methods
    
    private fun loadNostrPrivateKey(stateManager: SecureIdentityStateManager): String? {
        return try {
            // Use public methods instead of reflection to access the encrypted preferences
            stateManager.getSecureValue(NOSTR_PRIVATE_KEY)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load Nostr private key: ${e.message}")
            null
        }
    }
    
    private fun saveNostrPrivateKey(stateManager: SecureIdentityStateManager, privateKeyHex: String) {
        try {
            // Use public methods instead of reflection to access the encrypted preferences
            stateManager.storeSecureValue(NOSTR_PRIVATE_KEY, privateKeyHex)
                
            Log.d(TAG, "Saved Nostr private key to secure storage")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to save Nostr private key: ${e.message}")
            throw e
        }
    }
    
    private fun getOrCreateDeviceSeed(stateManager: SecureIdentityStateManager): ByteArray {
        try {
            val existingSeed = stateManager.getSecureValue(DEVICE_SEED_KEY)
            if (existingSeed != null) {
                return android.util.Base64.decode(existingSeed, android.util.Base64.DEFAULT)
            }

            return synchronized(deviceSeedInitLock) {
                val recheckedSeed = stateManager.getSecureValue(DEVICE_SEED_KEY)
                if (recheckedSeed != null) {
                    return@synchronized android.util.Base64.decode(recheckedSeed, android.util.Base64.DEFAULT)
                }

                // Generate new seed
                val seed = ByteArray(32)
                SecureRandom().nextBytes(seed)

                val seedBase64 = android.util.Base64.encodeToString(seed, android.util.Base64.DEFAULT)
                stateManager.storeSecureValue(DEVICE_SEED_KEY, seedBase64)

                Log.d(TAG, "Generated new device seed for geohash identity derivation")
                seed
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to get/create device seed: ${e.message}")
            throw e
        }
    }
}
