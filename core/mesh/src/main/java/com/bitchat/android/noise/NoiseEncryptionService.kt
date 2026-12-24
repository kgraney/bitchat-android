package com.bitchat.android.noise

import android.content.Context
import android.os.SystemClock
import android.util.Log
import com.bitchat.android.identity.SecureIdentityStateManager
import com.bitchat.android.mesh.PeerFingerprintManager
import com.bitchat.core.cryptoGenerateX25519Keypair
import com.bitchat.core.publicKeyFingerprintHex

/**
 * Main Noise encryption service backed by `bitchat-core`.
 *
 * Manages:
 * - Static X25519 identity key (persistent across sessions in AndroidKeyStore-backed prefs)
 * - Noise session management for each peer
 * - Peer fingerprint mapping after Noise authentication
 */
class NoiseEncryptionService(private val context: Context) {

    companion object {
        private const val TAG = "NoiseEncryptionService"
    }

    // Static identity key (persistent across app restarts) - loaded from secure storage
    private var staticIdentityPrivateKey: ByteArray
    private var staticIdentityPublicKey: ByteArray

    // Session management
    private lateinit var sessionManager: NoiseSessionManager

    // Identity management for peer ID rotation support
    private val identityStateManager: SecureIdentityStateManager

    // Centralized fingerprint management - NO LOCAL STORAGE
    private val fingerprintManager = PeerFingerprintManager.getInstance()

    // Callbacks
    var onPeerAuthenticated: ((String, String) -> Unit)? = null // (peerID, fingerprint)
    /** A retry-owning handshake timed out; see [NoiseSessionManager.onHandshakeRecoveryRequired]. */
    var onHandshakeRecoveryRequired: ((NoiseHandshakeRecoveryRequest) -> Unit)? = null

    init {
        identityStateManager = SecureIdentityStateManager(context)
        staticIdentityPrivateKey = ByteArray(32)
        staticIdentityPublicKey = ByteArray(32)

        loadOrGenerateKeys()
        initializeSessionManager()
    }

    private fun initializeSessionManager() {
        val localPeerID = calculateFingerprint(staticIdentityPublicKey).take(16)
        sessionManager = NoiseSessionManager(
            staticIdentityPrivateKey,
            staticIdentityPublicKey,
            localPeerID,
            clock = SystemClock::elapsedRealtime
        )

        sessionManager.onSessionEstablished = { peerID, remoteStaticKey ->
            handleSessionEstablished(peerID, remoteStaticKey)
        }
        sessionManager.onHandshakeRecoveryRequired = { request ->
            onHandshakeRecoveryRequired?.invoke(request)
        }
    }

    private fun loadOrGenerateKeys() {
        val loadedKeyPair = identityStateManager.loadStaticKey()
        if (loadedKeyPair != null) {
            staticIdentityPrivateKey = loadedKeyPair.first
            staticIdentityPublicKey = loadedKeyPair.second
            Log.d(TAG, "Identity loaded: ${calculateFingerprint(staticIdentityPublicKey).take(16)}")
        } else {
            val keyPair = generateKeyPair()
            staticIdentityPrivateKey = keyPair.first
            staticIdentityPublicKey = keyPair.second
            identityStateManager.saveStaticKey(staticIdentityPrivateKey, staticIdentityPublicKey)
        }
    }

    // MARK: - Public Interface

    /** Get our static public key data for sharing (32 bytes). */
    fun getStaticPublicKeyData(): ByteArray = staticIdentityPublicKey.clone()

    /** Get our identity fingerprint (SHA-256 hash of static public key) via `bitchat-core`. */
    fun getIdentityFingerprint(): String = publicKeyFingerprintHex(staticIdentityPublicKey)

    fun getAuthenticatedSession(peerID: String): AuthenticatedNoiseSession? =
        sessionManager.getAuthenticatedSession(peerID)

    fun withAuthenticatedSession(
        peerID: String,
        expectedSession: AuthenticatedNoiseSession,
        action: () -> Boolean
    ): Boolean = sessionManager.withAuthenticatedSession(peerID, expectedSession, action)

    /** Clear persistent identity (for panic mode). */
    fun clearPersistentIdentity(): Boolean {
        Log.w(TAG, "Panic: clearing persistent identity and rotating in-memory keys")

        val storageCleared = identityStateManager.clearIdentityData()
        if (::sessionManager.isInitialized) {
            sessionManager.shutdown()
        }
        loadOrGenerateKeys()
        initializeSessionManager()

        return storageCleared
    }

    // MARK: - Handshake Management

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

    @Throws(Exception::class)
    fun initiateReconnectHandshake(peerID: String): ByteArray? =
        sessionManager.initiateReconnectHandshake(peerID)

    fun abandonReconnectHandshake(peerID: String, message1: ByteArray): Boolean =
        sessionManager.abandonReconnectHandshake(peerID, message1)

    fun prepareHandshakeRecovery(request: NoiseHandshakeRecoveryRequest): ByteArray? =
        sessionManager.prepareHandshakeRecovery(request)

    fun cancelHandshakeRecovery(request: NoiseHandshakeRecoveryRequest) {
        sessionManager.cancelHandshakeRecovery(request)
    }

    @Throws(Exception::class)
    fun processHandshakeMessageWithResult(
        data: ByteArray,
        peerID: String
    ): NoiseHandshakeProcessingResult =
        sessionManager.processHandshakeMessageWithResult(peerID, data)

    fun hasEstablishedSession(peerID: String): Boolean =
        sessionManager.hasEstablishedSession(peerID)

    fun hasAnySession(peerID: String): Boolean = sessionManager.hasAnySession(peerID)

    fun isAwaitingResponderHandshakeCompletion(peerID: String): Boolean =
        sessionManager.isAwaitingResponderHandshakeCompletion(peerID)

    fun getSessionState(peerID: String): NoiseSession.NoiseSessionState =
        sessionManager.getSessionState(peerID)

    // MARK: - Encryption/Decryption

    fun encrypt(data: ByteArray, peerID: String): ByteArray? {
        if (!hasEstablishedSession(peerID)) {
            Log.w(TAG, "No established session with $peerID, handshake required")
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

    fun getPeerFingerprint(peerID: String): String? =
        fingerprintManager.getFingerprintForPeer(peerID)

    fun removePeer(peerID: String) {
        sessionManager.removeSession(peerID)
        fingerprintManager.removePeer(peerID)
    }

    // MARK: - Private Helpers

    private fun generateKeyPair(): Pair<ByteArray, ByteArray> {
        val kp = cryptoGenerateX25519Keypair()
        return Pair(kp.privateKey, kp.publicKey)
    }

    private fun handleSessionEstablished(peerID: String, remoteStaticKey: ByteArray) {
        fingerprintManager.storeFingerprintForPeer(peerID, remoteStaticKey)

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

        val fingerprint = calculateFingerprint(remoteStaticKey)
        onPeerAuthenticated?.invoke(peerID, fingerprint)
    }

    private fun calculateFingerprint(publicKey: ByteArray): String =
        publicKeyFingerprintHex(publicKey)

    fun shutdown() {
        if (::sessionManager.isInitialized) {
            sessionManager.shutdown()
        }
    }
}
