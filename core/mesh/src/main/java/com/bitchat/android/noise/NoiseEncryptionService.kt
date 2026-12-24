package com.bitchat.android.noise

import android.content.Context
import android.os.SystemClock
import android.util.Log
import com.bitchat.android.identity.SecureIdentityStateManager
import com.bitchat.android.mesh.PeerFingerprintManager
import com.bitchat.core.cryptoEd25519Sign
import com.bitchat.core.cryptoEd25519Verify
import com.bitchat.core.cryptoGenerateEd25519Keypair
import com.bitchat.core.cryptoGenerateX25519Keypair
import com.bitchat.core.cryptoSignPacket
import com.bitchat.core.cryptoVerifyPacketSignature
import com.bitchat.core.publicKeyFingerprintHex

/**
 * Main Noise encryption service - 100% compatible with iOS implementation
 * 
 * This service manages:
 * - Static identity keys (persistent across sessions)
 * - Noise session management for each peer
 * - Channel encryption using password-derived keys
 * - Peer fingerprint mapping and identity persistence
 */
class NoiseEncryptionService(private val context: Context) {
    
    companion object {
        private const val TAG = "NoiseEncryptionService"
        
        // Session limits for performance and security
        private const val REKEY_TIME_LIMIT = com.bitchat.android.util.AppConstants.Noise.REKEY_TIME_LIMIT_MS // 1 hour (same as iOS)
        private const val REKEY_MESSAGE_LIMIT = com.bitchat.android.util.AppConstants.Noise.REKEY_MESSAGE_LIMIT_ENCRYPTION // 1k messages (matches iOS) (same as iOS)
    }
    
    // Static identity key (persistent across app restarts) - loaded from secure storage
    private var staticIdentityPrivateKey: ByteArray
    private var staticIdentityPublicKey: ByteArray
    
    // Ed25519 signing key (persistent across app restarts) - loaded from secure storage
    private var signingPrivateKey: ByteArray
    private var signingPublicKey: ByteArray
    
    // Session management
    private lateinit var sessionManager: NoiseSessionManager
    
    // Channel encryption for password-protected channels
    private val channelEncryption = NoiseChannelEncryption()
    
    // Identity management for peer ID rotation support
    private val identityStateManager: SecureIdentityStateManager
    
    // Centralized fingerprint management - NO LOCAL STORAGE
    private val fingerprintManager = PeerFingerprintManager.getInstance()
    
    // Callbacks
    var onPeerAuthenticated: ((String, String) -> Unit)? = null // (peerID, fingerprint)
    var onHandshakeRequired: ((String) -> Unit)? = null // peerID needs handshake
    /** A retry-owning handshake timed out; see [NoiseSessionManager.onHandshakeRecoveryRequired]. */
    var onHandshakeRecoveryRequired: ((NoiseHandshakeRecoveryRequest) -> Unit)? = null
    
    init {
        // Initialize identity state manager for persistent storage
        identityStateManager = SecureIdentityStateManager(context)
        
        // Load or create keys - temporary placeholders
        staticIdentityPrivateKey = ByteArray(32)
        staticIdentityPublicKey = ByteArray(32)
        signingPrivateKey = ByteArray(32)
        signingPublicKey = ByteArray(32)
        
        loadOrGenerateKeys()
        
        // Initialize session manager
        initializeSessionManager()
    }
    
    private fun initializeSessionManager() {
        // Create new session manager with current keys
        val localPeerID = calculateFingerprint(staticIdentityPublicKey).take(16)
        sessionManager = NoiseSessionManager(
            staticIdentityPrivateKey,
            staticIdentityPublicKey,
            localPeerID,
            clock = SystemClock::elapsedRealtime
        )
        
        // Set up session callbacks
        sessionManager.onSessionEstablished = { peerID, remoteStaticKey ->
            handleSessionEstablished(peerID, remoteStaticKey)
        }
        sessionManager.onHandshakeRecoveryRequired = { request ->
            onHandshakeRecoveryRequired?.invoke(request)
        }
        
        // Ensure any other callbacks are wired if needed
        // sessionManager.onSessionFailed could be wired if we exposed it
    }
    
    private fun loadOrGenerateKeys() {
        // Load or create static identity key (persistent across sessions)
        val loadedKeyPair = identityStateManager.loadStaticKey()
        if (loadedKeyPair != null) {
            staticIdentityPrivateKey = loadedKeyPair.first
            staticIdentityPublicKey = loadedKeyPair.second
            Log.d(TAG, "Identity loaded: ${calculateFingerprint(staticIdentityPublicKey).take(16)}")
        } else {
            // Generate new identity key pair
            val keyPair = generateKeyPair()
            staticIdentityPrivateKey = keyPair.first
            staticIdentityPublicKey = keyPair.second
            
            // Save to secure storage
            identityStateManager.saveStaticKey(staticIdentityPrivateKey, staticIdentityPublicKey)
        }
        
        // Load or create Ed25519 signing key (persistent across sessions)
        val loadedSigningKeyPair = identityStateManager.loadSigningKey()
        if (loadedSigningKeyPair != null) {
            signingPrivateKey = loadedSigningKeyPair.first
            signingPublicKey = loadedSigningKeyPair.second
        } else {
            // Generate new Ed25519 signing key pair
            val signingKeyPair = generateEd25519KeyPair()
            signingPrivateKey = signingKeyPair.first
            signingPublicKey = signingKeyPair.second
            
            // Save to secure storage
            identityStateManager.saveSigningKey(signingPrivateKey, signingPublicKey)
        }
    }

    // MARK: - Public Interface
    
    /**
     * Get our static public key data for sharing (32 bytes)
     */
    fun getStaticPublicKeyData(): ByteArray {
        return staticIdentityPublicKey.clone()
    }

    /**
     * Get our signing public key data for sharing (32 bytes)
     */
    fun getSigningPublicKeyData(): ByteArray {
        return signingPublicKey.clone()
    }
    
    /**
     * Get our identity fingerprint (SHA-256 hash of static public key) via `bitchat-core`.
     */
    fun getIdentityFingerprint(): String = publicKeyFingerprintHex(staticIdentityPublicKey)
    
    /**
     * Get peer's public key data (if we have a session)
     */
    fun getPeerPublicKeyData(peerID: String): ByteArray? {
        return sessionManager.getRemoteStaticKey(peerID)
    }

    fun getAuthenticatedSession(peerID: String): AuthenticatedNoiseSession? =
        sessionManager.getAuthenticatedSession(peerID)

    fun withAuthenticatedSession(
        peerID: String,
        expectedSession: AuthenticatedNoiseSession,
        action: () -> Boolean
    ): Boolean = sessionManager.withAuthenticatedSession(peerID, expectedSession, action)
    
    /**
     * Clear persistent identity (for panic mode)
     */
    fun clearPersistentIdentity(): Boolean {
        Log.w(TAG, "Panic: clearing persistent identity and rotating in-memory keys")
        
        // 1. Clear storage
        val storageCleared = identityStateManager.clearIdentityData()
        
        // 2. Clear all sessions immediately
        if (::sessionManager.isInitialized) {
            sessionManager.shutdown()
        }
        
        // 3. Regenerate keys immediately (in-memory rotation)
        loadOrGenerateKeys()
        
        // 4. Re-initialize SessionManager with new keys
        initializeSessionManager()

        return storageCleared
    }
    
    // MARK: - Handshake Management
    
    /**
     * Initiate a Noise handshake with a peer
     * Returns the first handshake message to send
     */
    fun initiateHandshake(
        peerID: String,
        replaceEstablished: Boolean = false,
        retryOnTimeout: Boolean = false
    ): ByteArray? {
        return try {
            sessionManager.initiateHandshake(peerID, replaceEstablished, retryOnTimeout)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to initiate handshake with $peerID: ${e.message}")
            null
        }
    }

    /**
     * Revalidate an established session with a fresh handshake; see
     * [NoiseSessionManager.initiateReconnectHandshake].
     */
    @Throws(Exception::class)
    fun initiateReconnectHandshake(peerID: String): ByteArray? =
        sessionManager.initiateReconnectHandshake(peerID)

    /** See [NoiseSessionManager.abandonReconnectHandshake]. */
    fun abandonReconnectHandshake(peerID: String, message1: ByteArray): Boolean =
        sessionManager.abandonReconnectHandshake(peerID, message1)

    fun prepareHandshakeRecovery(request: NoiseHandshakeRecoveryRequest): ByteArray? =
        sessionManager.prepareHandshakeRecovery(request)

    fun cancelHandshakeRecovery(request: NoiseHandshakeRecoveryRequest) {
        sessionManager.cancelHandshakeRecovery(request)
    }
    
    /**
     * Process an incoming handshake message
     * Returns response message if needed, null if handshake complete or failed
     */
    fun processHandshakeMessage(data: ByteArray, peerID: String): ByteArray? {
        return try {
            processHandshakeMessageWithResult(data, peerID).response
        } catch (e: Exception) {
            Log.e(TAG, "Failed to process handshake from $peerID: ${e.message}")
            null
        }
    }

    /**
     * Typed handshake result for security-sensitive callers that must distinguish a null response
     * from a newly authenticated session or a rejected handshake. Identity mismatch exceptions are
     * intentionally propagated to the caller.
     */
    @Throws(Exception::class)
    fun processHandshakeMessageWithResult(
        data: ByteArray,
        peerID: String
    ): NoiseHandshakeProcessingResult {
        return sessionManager.processHandshakeMessageWithResult(peerID, data)
    }
    
    /**
     * Check if we have an established session with a peer
     */
    fun hasEstablishedSession(peerID: String): Boolean {
        return sessionManager.hasEstablishedSession(peerID)
    }

    /**
     * Check if any session (handshaking, established, or candidate) exists for a peer.
     */
    fun hasAnySession(peerID: String): Boolean = sessionManager.hasAnySession(peerID)

    /**
     * True when a responder handshake for [peerID] is waiting for Message 3.
     */
    fun isAwaitingResponderHandshakeCompletion(peerID: String): Boolean =
        sessionManager.isAwaitingResponderHandshakeCompletion(peerID)
    
    /**
     * Get session state for a peer (for UI state display)
     */
    fun getSessionState(peerID: String): NoiseSession.NoiseSessionState {
        return sessionManager.getSessionState(peerID)
    }
    
    // MARK: - Encryption/Decryption
    
    /**
     * Encrypt data for a specific peer using established Noise session
     */
    fun encrypt(data: ByteArray, peerID: String): ByteArray? {
        if (!hasEstablishedSession(peerID)) {
            Log.w(TAG, "No established session with $peerID, handshake required. TODO: IMPLEMENT HANDSHAKE INIT")
            onHandshakeRequired?.invoke(peerID)
            return null
        }
        
        return try {
            sessionManager.encrypt(data, peerID)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to encrypt for $peerID: ${e.message}")
            null
        }
    }

    @Throws(Exception::class)
    fun encryptForSession(
        data: ByteArray,
        peerID: String,
        expectedSession: AuthenticatedNoiseSession
    ): ByteArray = sessionManager.encryptForSession(data, peerID, expectedSession)
    
    /**
     * Decrypt data from a specific peer using established Noise session
     */
    fun decrypt(encryptedData: ByteArray, peerID: String): ByteArray? {
        if (!hasEstablishedSession(peerID)) {
            Log.w(TAG, "No established session with $peerID")
            return null
        }
        
        return try {
            sessionManager.decrypt(encryptedData, peerID)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to decrypt from $peerID: ${e.message}")
            null
        }
    }

    fun decryptWithSession(encryptedData: ByteArray, peerID: String): NoiseDecryptionResult? =
        decryptWithSessionOrFailure(encryptedData, peerID).first

    fun decryptWithSessionOrFailure(
        encryptedData: ByteArray,
        peerID: String
    ): Pair<NoiseDecryptionResult?, String?> =
        try {
            sessionManager.decryptWithSession(encryptedData, peerID) to null
        } catch (e: Exception) {
            Log.e(TAG, "Failed generation-bound decryption from $peerID: ${e.message}")
            null to noiseDecryptErrorKind(e)
        }
    
    // MARK: - Peer Management
    
    /**
     * Get fingerprint for a peer (returns null if peer unknown)
     */
    fun getPeerFingerprint(peerID: String): String? {
        return fingerprintManager.getFingerprintForPeer(peerID)
    }
    
    /**
     * Get current peer ID for a fingerprint (returns null if not currently online)
     */
    fun getPeerID(fingerprint: String): String? {
        return fingerprintManager.getPeerIDForFingerprint(fingerprint)
    }
    
    /**
     * Remove a peer session (called when peer disconnects)
     */
    fun removePeer(peerID: String) {
        sessionManager.removeSession(peerID)
        
        // Clean up fingerprint mappings via centralized manager
        fingerprintManager.removePeer(peerID)
    }
    
    /**
     * Update peer ID mapping (for peer ID rotation)
     * This allows favorites/blocking to persist across peer ID changes
     */
    fun updatePeerIDMapping(oldPeerID: String?, newPeerID: String, fingerprint: String) {
        // Use centralized fingerprint manager for peer ID rotation
        fingerprintManager.updatePeerIDMapping(oldPeerID, newPeerID, fingerprint)
    }
    
    // MARK: - Channel Encryption
    
    /**
     * Set password for a channel (derives encryption key)
     */
    fun setChannelPassword(password: String, channel: String) {
        channelEncryption.setChannelPassword(password, channel)
    }
    
    /**
     * Encrypt message for a password-protected channel
     */
    fun encryptChannelMessage(message: String, channel: String): ByteArray? {
        return try {
            channelEncryption.encryptChannelMessage(message, channel)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to encrypt channel message for $channel: ${e.message}")
            null
        }
    }
    
    /**
     * Decrypt channel message
     */
    fun decryptChannelMessage(encryptedData: ByteArray, channel: String): String? {
        return try {
            channelEncryption.decryptChannelMessage(encryptedData, channel)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to decrypt channel message for $channel: ${e.message}")
            null
        }
    }
    
    /**
     * Remove channel password (when leaving channel)
     */
    fun removeChannelPassword(channel: String) {
        channelEncryption.removeChannelPassword(channel)
    }
    
    // MARK: - Session Maintenance
    
    /**
     * Get sessions that need rekey based on time or message count
     */
    fun getSessionsNeedingRekey(): List<String> {
        return sessionManager.getSessionsNeedingRekey()
    }
    
    /**
     * Initiate rekey for a session (replaces old session with new handshake)
     */
    fun initiateRekey(peerID: String): ByteArray? {
        Log.d(TAG, "Rekeying session with $peerID")
        
        // Remove old session
        sessionManager.removeSession(peerID)
        
        // Start new handshake
        return initiateHandshake(peerID)
    }
    
    // MARK: - Private Helpers
    
    /**
     * Generate a new Curve25519 key pair via `bitchat-core`.
     * Returns (privateKey, publicKey) as 32-byte arrays.
     */
    private fun generateKeyPair(): Pair<ByteArray, ByteArray> {
        val kp = cryptoGenerateX25519Keypair()
        return Pair(kp.privateKey, kp.publicKey)
    }
    
    /**
     * Handle session establishment (called when Noise handshake completes)
     */
    private fun handleSessionEstablished(peerID: String, remoteStaticKey: ByteArray) {
        // Store fingerprint mapping via centralized manager
        // This is the ONLY place where fingerprints are stored - after successful Noise handshake
        fingerprintManager.storeFingerprintForPeer(peerID, remoteStaticKey)

        // Preserve the canonical peerID -> npub index, but only after Noise proves possession of
        // the static key. Announcement-time indexing was unsafe because a peer can copy another
        // party's public Noise key without possessing its private key.
        try {
            com.bitchat.android.favorites.FavoritesPersistenceService.shared
                .findNostrPubkey(remoteStaticKey)
                ?.let { npub ->
                    com.bitchat.android.favorites.FavoritesPersistenceService.shared
                        .updateNostrPublicKeyForPeerID(peerID, npub)
                }
        } catch (_: Exception) {
            // Favorites may not be initialized in isolated/background crypto tests.
        }
        
        // Calculate fingerprint for logging and callback
        val fingerprint = calculateFingerprint(remoteStaticKey)
        
        
        // Notify about authentication
        onPeerAuthenticated?.invoke(peerID, fingerprint)
    }
    
    /**
     * Calculate fingerprint from public key (SHA-256 hash) via `bitchat-core`.
     */
    private fun calculateFingerprint(publicKey: ByteArray): String =
        publicKeyFingerprintHex(publicKey)
    
    // MARK: - Packet Signing/Verification

    /**
     * Sign a BitchatPacket using our Ed25519 signing key via `bitchat-core`.
     */
    fun signPacket(packet: com.bitchat.android.protocol.BitchatPacket): com.bitchat.android.protocol.BitchatPacket? {
        return try {
            val signed = cryptoSignPacket(
                com.bitchat.android.protocol.BinaryProtocol.toCorePacket(packet),
                signingPrivateKey
            )
            com.bitchat.android.protocol.BinaryProtocol.fromCorePacket(signed)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to sign packet: ${e.message}")
            null
        }
    }

    /**
     * Verify a BitchatPacket signature (including legacy preimages) via `bitchat-core`.
     */
    fun verifyPacketSignature(packet: com.bitchat.android.protocol.BitchatPacket, publicKey: ByteArray): Boolean {
        if (packet.signature == null) return false
        return try {
            cryptoVerifyPacketSignature(
                com.bitchat.android.protocol.BinaryProtocol.toCorePacket(packet),
                publicKey
            )
        } catch (e: Exception) {
            Log.e(TAG, "Failed to verify packet signature: ${e.message}")
            false
        }
    }

    /**
     * Sign data with our Ed25519 signing key
     */
    fun signData(data: ByteArray): ByteArray? {
        return try {
            // For simplicity, we'll implement this using BouncyCastle which should be available
            // In a production system, you might want to use the Android Keystore
            signWithEd25519(data, signingPrivateKey)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to sign data: ${e.message}")
            null
        }
    }

    /**
     * Verify signature with a public key
     */
    fun verifySignature(signature: ByteArray, data: ByteArray, publicKey: ByteArray): Boolean {
        return try {
            verifyWithEd25519(signature, data, publicKey)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to verify signature: ${e.message}")
            false
        }
    }

    /**
     * Generate a new Ed25519 key pair for signing via `bitchat-core`.
     * Returns (seed, publicKey) as 32-byte arrays.
     */
    private fun generateEd25519KeyPair(): Pair<ByteArray, ByteArray> {
        val kp = cryptoGenerateEd25519Keypair()
        return Pair(kp.privateKey, kp.publicKey)
    }

    /**
     * Sign data with Ed25519 private key via `bitchat-core`.
     */
    private fun signWithEd25519(data: ByteArray, privateKey: ByteArray): ByteArray =
        cryptoEd25519Sign(privateKey, data)

    /**
     * Verify Ed25519 signature via `bitchat-core`.
     */
    private fun verifyWithEd25519(signature: ByteArray, data: ByteArray, publicKey: ByteArray): Boolean =
        cryptoEd25519Verify(publicKey, data, signature)

    /**
     * Clean shutdown
     */
    fun shutdown() {
        if (::sessionManager.isInitialized) {
            sessionManager.shutdown()
        }
        channelEncryption.clear()
        // No need to clear fingerprints here - they are managed centrally
    }
}

/**
 * Noise-specific errors
 */
sealed class NoiseEncryptionError(message: String) : Exception(message) {
    object HandshakeRequired : NoiseEncryptionError("Handshake required before encryption")
    object SessionNotEstablished : NoiseEncryptionError("No established Noise session")
    object InvalidMessage : NoiseEncryptionError("Invalid message format")
    class HandshakeFailed(cause: Throwable) : NoiseEncryptionError("Handshake failed: ${cause.message}")
}
