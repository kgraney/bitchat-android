package com.bitchat.android.noise

import android.util.Log
import com.bitchat.core.CryptoException
import com.bitchat.core.NoiseRole
import com.bitchat.core.NoiseSession as CoreNoiseSession

/**
 * Individual Noise session for a specific peer backed by shared Rust `bitchat-core`
 * (`Noise_XX_25519_ChaChaPoly_SHA256`, formally verified handshake/replay/peer-ID binding).
 */
class NoiseSession(
    private val peerID: String,
    private val isInitiator: Boolean,
    private val localStaticPrivateKey: ByteArray,
    private val localStaticPublicKey: ByteArray,
    /** Monotonic milliseconds for every duration this session measures; see [NoiseSessionManager]. */
    private val clock: () -> Long
) {
    
    companion object {
        private const val TAG = "NoiseSession"

        // Rekey thresholds (same as iOS)
        private const val REKEY_TIME_LIMIT = com.bitchat.android.util.AppConstants.Noise.REKEY_TIME_LIMIT_MS // 1 hour
        private const val REKEY_MESSAGE_LIMIT = com.bitchat.android.util.AppConstants.Noise.REKEY_MESSAGE_LIMIT_SESSION // 10k messages

        // XX Pattern Message Sizes (exactly matching iOS implementation)
        private const val XX_MESSAGE_1_SIZE = 32      // -> e (ephemeral key only)
        private const val HIGH_NONCE_WARNING_THRESHOLD = com.bitchat.android.util.AppConstants.Noise.HIGH_NONCE_WARNING_THRESHOLD

        private fun parsePeerIdBytesOrNull(peerID: String): ByteArray? {
            if (peerID.length != NoisePeerIdentity.WIRE_PEER_ID_LENGTH) return null
            val out = ByteArray(8)
            for (i in 0 until 8) {
                val hi = Character.digit(peerID[i * 2], 16)
                val lo = Character.digit(peerID[i * 2 + 1], 16)
                if (hi < 0 || lo < 0) return null
                // Matches NoisePeerIdentity: strictly lowercase hex.
                if (peerID[i * 2] in 'A'..'F' || peerID[i * 2 + 1] in 'A'..'F') return null
                out[i] = ((hi shl 4) or lo).toByte()
            }
            return out
        }
    }

    // Shared Rust Noise XX session (formally verified handshake, peer-ID binding, replay window)
    private var coreSession: CoreNoiseSession? = null

    // Session state
    private var state: NoiseSessionState = NoiseSessionState.Uninitialized
    private val creationTime = clock()
    private var handshakeStartMs: Long? = null
    private var lastHandshakeActivityMs: Long? = null
    private var handshakeMessage1: ByteArray? = null

    // Session counters
    private var messagesSent = 0L
    private var messagesReceived = 0L

    // Dedicated lock for cipher operations
    private val cipherLock = Any()

    // Remote peer information
    private var remoteStaticPublicKey: ByteArray? = null
    private var handshakeHash: ByteArray? = null
    
    // MARK: - Session State
    
    /**
     * Session states matching iOS implementation
     */
    sealed class NoiseSessionState {
        object Uninitialized : NoiseSessionState()
        object Handshaking : NoiseSessionState()
        object Established : NoiseSessionState()
        data class Failed(val error: Throwable) : NoiseSessionState()
        
        override fun toString(): String = when (this) {
            is Uninitialized -> "uninitialized"
            is Handshaking -> "handshaking"
            is Established -> "established"
            is Failed -> "failed: ${error.message}"
        }
    }
    
    fun getState(): NoiseSessionState = state
    fun isEstablished(): Boolean = state is NoiseSessionState.Established
    fun isHandshaking(): Boolean = state is NoiseSessionState.Handshaking
    fun getCreationTime(): Long = creationTime
    fun isInitiatorRole(): Boolean = isInitiator
    fun getHandshakeStartMs(): Long? = handshakeStartMs
    fun getLastHandshakeActivityMs(): Long? = lastHandshakeActivityMs

    internal fun getHandshakeMessage1(): ByteArray? = handshakeMessage1?.clone()

    internal fun updateViewState(newState: NoiseSessionState) {
        state = newState
    }
    
    init {
        try {
            validateStaticKeys()
        } catch (e: Exception) {
            state = NoiseSessionState.Failed(e)
            Log.e(TAG, "Failed to initialize Noise session: ${e.message}")
        }
    }
    
    /**
     * Validate static keys before using them
     */
    private fun validateStaticKeys() {
        if (localStaticPrivateKey.size != 32) {
            throw IllegalArgumentException("Local static private key must be 32 bytes, got ${localStaticPrivateKey.size}")
        }
        if (localStaticPublicKey.size != 32) {
            throw IllegalArgumentException("Local static public key must be 32 bytes, got ${localStaticPublicKey.size}")
        }
        
        // Check for all-zero keys (invalid)
        if (localStaticPrivateKey.all { it == 0.toByte() }) {
            throw IllegalArgumentException("Local static private key cannot be all zeros")
        }
        if (localStaticPublicKey.all { it == 0.toByte() }) {
            throw IllegalArgumentException("Local static public key cannot be all zeros")
        }
    }
    
    private fun nowMsU64(): ULong = clock().coerceAtLeast(0L).toULong()

    private fun ensureCoreSession(nowMs: ULong): CoreNoiseSession {
        coreSession?.let { return it }
        val role = if (isInitiator) NoiseRole.INITIATOR else NoiseRole.RESPONDER
        val expectedPeerId = parsePeerIdBytesOrNull(peerID)
        val created = CoreNoiseSession.newXx(
            role = role,
            localStaticPrivateKey = localStaticPrivateKey,
            expectedRemotePeerId = expectedPeerId,
            nowMs = nowMs
        )
        coreSession = created
        return created
    }

    // MARK: - Real Handshake Implementation

    /**
     * Start handshake as INITIATOR via `bitchat-core`.
     * Returns e, the first handshake message for XX pattern (32 bytes).
     */
    @Synchronized
    fun startHandshake(): ByteArray {
        if (!isInitiator) {
            throw IllegalStateException("Only initiator can start handshake")
        }

        if (state != NoiseSessionState.Uninitialized) {
            throw IllegalStateException("Handshake already started")
        }

        try {
            val nowMs = nowMsU64()
            val core = ensureCoreSession(nowMs)
            state = NoiseSessionState.Handshaking
            if (handshakeStartMs == null) {
                handshakeStartMs = clock()
            }
            lastHandshakeActivityMs = clock()

            val firstMessage = core.startHandshake(nowMs)
            handshakeMessage1 = firstMessage

            if (firstMessage.size != XX_MESSAGE_1_SIZE) {
                Log.w(TAG, "XX message 1 size ${firstMessage.size} != expected $XX_MESSAGE_1_SIZE")
            }

            return firstMessage
        } catch (e: Exception) {
            state = NoiseSessionState.Failed(e)
            Log.e(TAG, "Failed to start handshake with $peerID: ${e.message}")
            throw e
        }
    }

    /**
     * Process incoming handshake message via `bitchat-core`.
     */
    @Synchronized
    fun processHandshakeMessage(message: ByteArray): ByteArray? {
        try {
            val nowMs = nowMsU64()
            if (state == NoiseSessionState.Uninitialized && !isInitiator) {
                ensureCoreSession(nowMs)
                state = NoiseSessionState.Handshaking
                if (handshakeStartMs == null) {
                    handshakeStartMs = clock()
                }
            }

            if (state != NoiseSessionState.Handshaking) {
                throw IllegalStateException("Invalid state for handshake: $state")
            }
            lastHandshakeActivityMs = clock()

            val core = coreSession ?: throw IllegalStateException("Handshake state is null")
            val response = try {
                core.processHandshakeMessage(message, nowMs)
            } catch (_: CryptoException.PeerIdentityMismatch) {
                throw NoiseSessionError.PeerIdentityMismatch(peerID, null)
            }

            if (core.isEstablished()) {
                val authenticatedRemoteKey = core.remoteStaticPublicKey()
                    ?: throw NoiseSessionError.HandshakeFailed
                val derivedPeerID = NoisePeerIdentity.derivePeerID(authenticatedRemoteKey)
                if (!NoisePeerIdentity.matchesClaimedPeerID(peerID, authenticatedRemoteKey)) {
                    authenticatedRemoteKey.fill(0)
                    core.close()
                    coreSession = null
                    throw NoiseSessionError.PeerIdentityMismatch(peerID, derivedPeerID)
                }
                remoteStaticPublicKey = authenticatedRemoteKey
                handshakeHash = core.handshakeHash()
                messagesSent = 0
                messagesReceived = 0
                state = NoiseSessionState.Established
                Log.i(TAG, "Handshake established with $peerID (${if (isInitiator) "initiator" else "responder"})")
            }

            return response
        } catch (e: Exception) {
            state = NoiseSessionState.Failed(e)
            Log.e(TAG, "Handshake failed with $peerID: ${e.message}", e)
            throw e
        }
    }

    // MARK: - Transport Encryption

    /**
     * Encrypt data in transport mode via `bitchat-core`.
     * Returns: `<4-byte BE nonce><ciphertext><16-byte tag>`.
     */
    fun encrypt(data: ByteArray): ByteArray {
        if (!isEstablished()) {
            throw IllegalStateException("Session not established")
        }

        synchronized(cipherLock) {
            if (!isEstablished()) {
                throw IllegalStateException("Session not established during cipher operation")
            }

            val core = coreSession ?: throw IllegalStateException("Send cipher not available")
            try {
                val encrypted = core.encrypt(data, nowMsU64())
                val currentNonce = messagesSent
                messagesSent++
                if (currentNonce > HIGH_NONCE_WARNING_THRESHOLD) {
                    Log.w(TAG, "High send nonce $currentNonce for $peerID - rekey recommended")
                }
                return encrypted
            } catch (e: CryptoException.NonceExceeded) {
                throw SessionError.NonceExceeded("Nonce value $messagesSent exceeds 4-byte limit")
            } catch (e: Exception) {
                Log.e(TAG, "Encryption failed for $peerID: ${e.message}")
                throw SessionError.EncryptionFailed
            }
        }
    }

    /**
     * Decrypt data in transport mode via `bitchat-core` with sliding-window replay protection.
     * Expects: `<4-byte BE nonce><ciphertext><16-byte tag>`.
     */
    fun decrypt(combinedPayload: ByteArray): ByteArray {
        if (!isEstablished()) {
            throw IllegalStateException("Session not established")
        }

        synchronized(cipherLock) {
            if (!isEstablished()) {
                throw IllegalStateException("Session not established during cipher operation")
            }

            val core = coreSession ?: throw IllegalStateException("Receive cipher not available")
            try {
                val plaintext = core.decrypt(combinedPayload, nowMsU64())
                messagesReceived++
                return plaintext
            } catch (e: Exception) {
                Log.w(TAG, "Decrypt failed for $peerID: ${e.message} (state=$state)")
                throw SessionError.DecryptionFailed
            }
        }
    }
    
    // MARK: - Session Information
    
    /**
     * Get remote static public key (available after handshake completion)
     */
    fun getRemoteStaticPublicKey(): ByteArray? {
        return remoteStaticPublicKey?.clone()
    }
    
    /**
     * Get handshake hash for channel binding
     */
    fun getHandshakeHash(): ByteArray? {
        return handshakeHash?.clone()
    }
    
    /**
     * Check if session needs rekeying
     */
    fun needsRekey(): Boolean {
        if (!isEstablished()) return false
        
        val timeLimit = clock() - creationTime > REKEY_TIME_LIMIT
        val messageLimit = (messagesSent + messagesReceived) > REKEY_MESSAGE_LIMIT
        
        return timeLimit || messageLimit
    }
    
    /**
     * Get session statistics
     */
    fun getSessionStats(): String = buildString {
        appendLine("NoiseSession with $peerID:")
        appendLine("  State: $state")
        appendLine("  Role: ${if (isInitiator) "initiator" else "responder"}")
        appendLine("  Messages sent: $messagesSent")
        appendLine("  Messages received: $messagesReceived")
        appendLine("  Session age: ${(clock() - creationTime) / 1000}s")
        appendLine("  Needs rekey: ${needsRekey()}")
        appendLine("  Has remote key: ${remoteStaticPublicKey != null}")
        appendLine("  Has core session: ${coreSession != null}")
    }

    /**
     * Reset session state
     */
    @Synchronized
    fun reset() {
        try {
            // Destroy existing state
            destroy()

            // Reset to uninitialized state (handshake will be initialized when needed)
            state = NoiseSessionState.Uninitialized
            messagesSent = 0
            messagesReceived = 0

            remoteStaticPublicKey = null
            handshakeHash = null
            handshakeMessage1 = null
        } catch (e: Exception) {
            state = NoiseSessionState.Failed(e)
            Log.e(TAG, "Failed to reset session: ${e.message}")
        }
    }

    /**
     * Clean up session resources securely
     */
    @Synchronized
    fun destroy() {
        try {
            coreSession?.close()

            // Clear sensitive data
            remoteStaticPublicKey?.fill(0)
            handshakeHash?.fill(0)

            // Null out references
            coreSession = null
            remoteStaticPublicKey = null
            handshakeHash = null

            if (state !is NoiseSessionState.Failed) {
                state = NoiseSessionState.Failed(Exception("Session destroyed"))
            }

        } catch (e: Exception) {
            Log.w(TAG, "Error during session cleanup: ${e.message}")
        }
    }
}

/**
 * Session-specific errors
 */
sealed class SessionError(message: String, cause: Throwable? = null) : Exception(message, cause) {
    object InvalidState : SessionError("Session in invalid state")
    object NotEstablished : SessionError("Session not established")
    object HandshakeFailed : SessionError("Handshake failed")
    object EncryptionFailed : SessionError("Encryption failed")
    object DecryptionFailed : SessionError("Decryption failed")
    class HandshakeInitializationFailed(message: String) : SessionError("Handshake initialization failed: $message")
    class NonceExceeded(message: String) : SessionError(message)
}
