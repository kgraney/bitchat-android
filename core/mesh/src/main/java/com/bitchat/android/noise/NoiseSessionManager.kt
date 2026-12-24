package com.bitchat.android.noise

import android.util.Log
import com.bitchat.core.AuthenticatedNoiseSession as CoreAuthenticatedNoiseSession
import com.bitchat.core.CryptoException
import com.bitchat.core.NoiseSessionManager as CoreNoiseSessionManager
import com.bitchat.core.NoiseSessionState as CoreNoiseSessionState
import com.bitchat.core.iosParityOpJson
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

data class NoiseHandshakeProcessingResult(
    val response: ByteArray?,
    val establishedNow: Boolean,
    /** The bound remote static key only when this exact call completed authentication. */
    val authenticatedRemoteStaticKey: ByteArray? = null,
    /** Handshake hash identifying that exact authenticated Noise generation. */
    val authenticatedSessionToken: ByteArray? = null
)

/**
 * One automatic handshake retry owed after an initiator handshake timed out. The token prevents a
 * stale or cancelled request from starting additional attempts.
 */
class NoiseHandshakeRecoveryRequest constructor(
    val peerID: String,
    internal val token: Long
)

/** Atomic snapshot of the live authenticated Noise generation. */
class AuthenticatedNoiseSession(
    remoteStaticKey: ByteArray,
    sessionToken: ByteArray
) {
    private val remoteStaticKeyBytes = remoteStaticKey.copyOf()
    private val sessionTokenBytes = sessionToken.copyOf()

    val remoteStaticKey: ByteArray get() = remoteStaticKeyBytes.copyOf()
    val sessionToken: ByteArray get() = sessionTokenBytes.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other ||
            (other is AuthenticatedNoiseSession &&
                remoteStaticKeyBytes.contentEquals(other.remoteStaticKeyBytes) &&
                sessionTokenBytes.contentEquals(other.sessionTokenBytes))

    override fun hashCode(): Int =
        31 * remoteStaticKeyBytes.contentHashCode() + sessionTokenBytes.contentHashCode()
}

/** Plaintext and generation binding captured atomically from the session that decrypted it. */
data class NoiseDecryptionResult(
    val plaintext: ByteArray,
    val authenticatedSession: AuthenticatedNoiseSession
)

/**
 * Maps a decryption throwable from [NoiseSessionManager] to the canonical `bitchat-core`
 * `CryptoError` kind string expected by `cryptoClassifyNoiseDecryptFailure`.
 */
fun noiseDecryptErrorKind(error: Throwable): String {
    val crypto = (error as? CryptoException) ?: (error.cause as? CryptoException)
    return when (crypto) {
        is CryptoException.NotEstablished -> "NotEstablished"
        is CryptoException.SessionNotFound -> "SessionNotFound"
        is CryptoException.SessionGenerationChanged -> "SessionGenerationChanged"
        is CryptoException.DecryptionFailed -> "DecryptionFailed"
        is CryptoException.InvalidCiphertext -> "InvalidCiphertext"
        is CryptoException.ReplayDetected -> "ReplayDetected"
        is CryptoException.MessageTooLarge -> "MessageTooLarge"
        is CryptoException.SessionExpired -> "SessionExpired"
        is CryptoException.SessionExhausted -> "SessionExhausted"
        is CryptoException.NonceExceeded -> "NonceExceeded"
        is CryptoException.PeerIdentityMismatch -> "PeerIdentityMismatch"
        is CryptoException.WeakPublicKey -> "WeakPublicKey"
        is CryptoException.InvalidState -> "InvalidState"
        else -> "DecryptionFailed"
    }
}

/**
 * Multi-peer Noise XX session manager backed by shared Rust `bitchat-core`
 * (`NoiseSessionManager`: simultaneous-initiation collision tie-breaking, non-destructive
 * replacement candidates, 30 s receive-only previous session slots, generation-pinned encryption,
 * and bounded single-retry timeout recovery tokens).
 *
 * [clock] returns monotonic milliseconds. It measures every duration here and in Rust
 * (handshake timeouts, the replaced-session lifetime, rekey age), so a wall-clock change can
 * neither extend nor cut short how long keys are kept. Production passes the elapsed-realtime
 * clock, which keeps counting through deep sleep.
 */
class NoiseSessionManager(
    private val localStaticPrivateKey: ByteArray,
    private val localStaticPublicKey: ByteArray,
    private val localPeerID: String,
    private val clock: () -> Long
) {
    companion object {
        private const val TAG = "NoiseSessionManager"
        private const val HANDSHAKE_SWEEP_INTERVAL_MS = 2_000L
        /** How long a replaced session still decrypts packets that were in flight under it. */
        internal const val PREVIOUS_SESSION_LIFETIME_MS = 30_000L
    }

    private val core = CoreNoiseSessionManager(localStaticPrivateKey, localPeerID)

    // Read-only view handles preserving generation object identity (`assertSame`/`assertNotSame`)
    // and role/state inspection for callers of `getSession(peerID)`. All cryptographic state and
    // policy lives strictly inside Rust `core`.
    private data class SessionHandle(
        val view: NoiseSession,
        val isInitiator: Boolean,
        val sessionToken: ByteArray?
    )

    private val sessionHandles = ConcurrentHashMap<String, SessionHandle>()

    private fun normalizeSlotKey(peerID: String): String {
        if (peerID.length == 16 && peerID.all { it in '0'..'9' || it in 'a'..'f' }) {
            return peerID
        }
        return runCatching {
            val req = JsonObject().apply { addProperty("peer_id", peerID) }
            JsonParser.parseString(
                iosParityOpJson("noise_normalize_slot_key", req.toString())
            ).asJsonObject.get("slot_key")?.asString
        }.getOrNull() ?: peerID.lowercase()
    }

    private val sweepLock = Any()
    private var sweepScheduler: ScheduledExecutorService? = null
    private var pendingSweep: ScheduledFuture<*>? = null
    @Volatile
    private var isShutdown = false

    private val sweepRunnable = Runnable {
        try {
            cleanupStaleHandshakes()
        } catch (e: Exception) {
            Log.w(TAG, "Handshake sweep failed: ${e.message}")
        } finally {
            synchronized(sweepLock) {
                pendingSweep = null
                if (!isShutdown && core.needsSweep()) {
                    scheduleNextSweepLocked()
                }
            }
        }
    }

    private fun nowMsU64(): ULong = clock().coerceAtLeast(0L).toULong()

    private fun ensureHandshakeSweepScheduled() {
        synchronized(sweepLock) {
            if (isShutdown || pendingSweep != null) return
            scheduleNextSweepLocked()
        }
    }

    private fun scheduleNextSweepLocked() {
        val scheduler = sweepScheduler ?: Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "NoiseHandshakeSweeper").apply { isDaemon = true }
        }.also { sweepScheduler = it }
        if (!scheduler.isShutdown) {
            pendingSweep = scheduler.schedule(
                sweepRunnable,
                HANDSHAKE_SWEEP_INTERVAL_MS,
                TimeUnit.MILLISECONDS
            )
        }
    }

    private fun newView(
        peerID: String,
        isInitiator: Boolean,
        state: NoiseSession.NoiseSessionState
    ): NoiseSession = NoiseSession(
        peerID = peerID,
        isInitiator = isInitiator,
        localStaticPrivateKey = localStaticPrivateKey,
        localStaticPublicKey = localStaticPublicKey,
        clock = clock
    ).apply { updateViewState(state) }

    private fun syncSessionHandleLocked(
        peerID: String,
        defaultInitiatorOnNewHandshaking: Boolean = false
    ) {
        val slotKey = normalizeSlotKey(peerID)
        when (core.sessionState(peerID)) {
            CoreNoiseSessionState.UNINITIALIZED -> {
                sessionHandles.remove(slotKey)
            }
            CoreNoiseSessionState.HANDSHAKING -> {
                val isResponder = core.isAwaitingResponderHandshakeCompletion(peerID)
                val isInit = if (isResponder) false else defaultInitiatorOnNewHandshaking
                val existing = sessionHandles[slotKey]
                if (existing != null && existing.sessionToken == null && existing.isInitiator == isInit) {
                    existing.view.updateViewState(NoiseSession.NoiseSessionState.Handshaking)
                } else {
                    sessionHandles[slotKey] = SessionHandle(
                        view = newView(slotKey, isInit, NoiseSession.NoiseSessionState.Handshaking),
                        isInitiator = isInit,
                        sessionToken = null
                    )
                }
            }
            CoreNoiseSessionState.ESTABLISHED -> {
                val auth = core.authenticatedSession(peerID)
                val token = auth?.sessionToken
                val existing = sessionHandles[slotKey]
                if (existing != null &&
                    token != null &&
                    existing.sessionToken != null &&
                    existing.sessionToken.contentEquals(token)
                ) {
                    existing.view.updateViewState(NoiseSession.NoiseSessionState.Established)
                } else {
                    val isInit = existing?.isInitiator ?: defaultInitiatorOnNewHandshaking
                    sessionHandles[slotKey] = SessionHandle(
                        view = newView(slotKey, isInit, NoiseSession.NoiseSessionState.Established),
                        isInitiator = isInit,
                        sessionToken = token?.copyOf()
                    )
                }
            }
        }
    }

    // Callbacks
    @Volatile
    var onSessionEstablished: ((String, ByteArray) -> Unit)? = null
    @Volatile
    var onSessionFailed: ((String, Throwable) -> Unit)? = null
    /**
     * Invoked, outside the manager lock, when a handshake that owns a retry timed out. The
     * receiver must call [prepareHandshakeRecovery] if the peer is still reachable and
     * [cancelHandshakeRecovery] otherwise.
     */
    @Volatile
    var onHandshakeRecoveryRequired: ((NoiseHandshakeRecoveryRequest) -> Unit)? = null

    // MARK: - Session Management

    /** Get a read-only session view for [peerID], or null when no primary session exists. */
    fun getSession(peerID: String): NoiseSession? = sessionHandles[normalizeSlotKey(peerID)]?.view

    /** Remove all active, candidate, previous, and recovery state for [peerID]. */
    @Synchronized
    fun removeSession(peerID: String) {
        core.removeSession(peerID)
        sessionHandles.remove(normalizeSlotKey(peerID))
    }

    /**
     * Initiate a Noise XX handshake with [peerID].
     *
     * With [retryOnTimeout], a newly started ordinary handshake that times out requests exactly
     * one automatic retry through [onHandshakeRecoveryRequired]. The retry itself never retries.
     */
    @Synchronized
    fun initiateHandshake(
        peerID: String,
        replaceEstablished: Boolean = false,
        retryOnTimeout: Boolean = false
    ): ByteArray? {
        val msg = try {
            core.initiateHandshake(peerID, replaceEstablished, retryOnTimeout, nowMsU64())
        } catch (e: CryptoException) {
            syncSessionHandleLocked(peerID)
            throw mapCryptoException(peerID, e)
        }
        syncSessionHandleLocked(peerID, defaultInitiatorOnNewHandshaking = true)
        if (msg != null) {
            ensureHandshakeSweepScheduled()
        }
        return msg
    }

    /**
     * Revalidate an established session with an ordinary XX handshake, without interrupting it.
     *
     * @throws NoiseSessionError.SessionNotEstablished when there is no established session.
     */
    @Synchronized
    fun initiateReconnectHandshake(peerID: String): ByteArray? {
        val msg = try {
            core.initiateReconnectHandshake(peerID, nowMsU64())
        } catch (e: CryptoException) {
            throw mapCryptoException(peerID, e)
        }
        if (msg != null) {
            ensureHandshakeSweepScheduled()
        }
        return msg
    }

    /**
     * Withdraw the reconnect attempt that produced [message1] because it could not be sent.
     */
    @Synchronized
    fun abandonReconnectHandshake(peerID: String, message1: ByteArray): Boolean =
        core.abandonReconnectHandshake(peerID, message1)

    /**
     * Start the single retry owned by [request], or transfer it to a handshake that is already
     * in progress.
     */
    @Synchronized
    fun prepareHandshakeRecovery(request: NoiseHandshakeRecoveryRequest): ByteArray? {
        val msg = core.prepareHandshakeRecovery(request.peerID, request.token.toULong(), nowMsU64())
        syncSessionHandleLocked(request.peerID, defaultInitiatorOnNewHandshaking = true)
        if (msg != null) {
            ensureHandshakeSweepScheduled()
        }
        return msg
    }

    /** Drop [request] without starting a handshake, for example because the peer is gone. */
    @Synchronized
    fun cancelHandshakeRecovery(request: NoiseHandshakeRecoveryRequest) {
        core.cancelHandshakeRecovery(request.peerID, request.token.toULong())
    }

    /** Handle incoming handshake message. */
    fun processHandshakeMessage(peerID: String, message: ByteArray): ByteArray? =
        processHandshakeMessageWithResult(peerID, message).response

    fun processHandshakeMessageWithResult(
        peerID: String,
        message: ByteArray
    ): NoiseHandshakeProcessingResult {
        var establishedRemoteKey: ByteArray? = null
        var establishedCallback: ((String, ByteArray) -> Unit)? = null
        var failedException: Exception? = null
        var failedCallback: ((String, Throwable) -> Unit)? = null
        var result: NoiseHandshakeProcessingResult? = null

        synchronized(this) {
            try {
                val coreResult = core.processHandshakeMessage(peerID, message, nowMsU64())
                syncSessionHandleLocked(peerID, defaultInitiatorOnNewHandshaking = false)
                if (core.needsSweep()) {
                    ensureHandshakeSweepScheduled()
                }
                if (coreResult.establishedNow) {
                    val remoteKey = coreResult.authenticatedRemoteStaticKey
                        ?: throw NoiseSessionError.HandshakeFailed
                    val sessionToken = coreResult.authenticatedSessionToken
                        ?: throw NoiseSessionError.HandshakeFailed
                    establishedRemoteKey = remoteKey
                    establishedCallback = onSessionEstablished
                    result = NoiseHandshakeProcessingResult(
                        response = coreResult.response,
                        establishedNow = true,
                        authenticatedRemoteStaticKey = remoteKey.copyOf(),
                        authenticatedSessionToken = sessionToken.copyOf()
                    )
                } else {
                    result = NoiseHandshakeProcessingResult(
                        response = coreResult.response,
                        establishedNow = false
                    )
                }
            } catch (e: Exception) {
                syncSessionHandleLocked(peerID, defaultInitiatorOnNewHandshaking = false)
                val mapped = if (e is CryptoException) mapCryptoException(peerID, e) else e
                Log.e(TAG, "Handshake failed with $peerID: ${mapped.message}")
                failedException = mapped
                failedCallback = onSessionFailed
                return@synchronized
            }
        }

        failedException?.let { err ->
            runCatching { failedCallback?.invoke(peerID, err) }
            throw err
        }

        establishedRemoteKey?.let { key ->
            establishedCallback?.invoke(peerID, key)
        }
        return checkNotNull(result)
    }

    /**
     * Actively expire handshakes that stopped progressing and replaced sessions past their
     * lifetime. Live established sessions are never touched here.
     */
    fun cleanupStaleHandshakes() {
        val (timedOutPeers, recoveries) = expireStaleHandshakesLocked(nowMsU64())
        val failureHandler = onSessionFailed
        if (failureHandler != null) {
            timedOutPeers.forEach { peerID ->
                runCatching { failureHandler(peerID, NoiseSessionError.HandshakeTimeout) }
            }
        }
        val handler = onHandshakeRecoveryRequired ?: return
        recoveries.forEach { request -> runCatching { handler(request) } }
    }

    @Synchronized
    private fun expireStaleHandshakesLocked(
        nowMs: ULong
    ): Pair<List<String>, List<NoiseHandshakeRecoveryRequest>> {
        val report = core.expireStaleHandshakes(nowMs)
        report.timedOutPeers.forEach { peerID ->
            syncSessionHandleLocked(peerID)
        }
        val recoveries = report.recoveryRequests.map { req ->
            NoiseHandshakeRecoveryRequest(req.peerId, req.token.toLong())
        }
        return report.timedOutPeers to recoveries
    }

    /** Encrypt data under the live established session for [peerID]. */
    @Synchronized
    fun encrypt(data: ByteArray, peerID: String): ByteArray {
        return try {
            core.encrypt(peerID, data, nowMsU64())
        } catch (e: CryptoException.SessionNotFound) {
            throw IllegalStateException("No session found for $peerID", e)
        } catch (e: CryptoException.NotEstablished) {
            throw IllegalStateException("Session not established with $peerID", e)
        } catch (e: CryptoException) {
            throw mapCryptoException(peerID, e)
        }
    }

    /** Encrypt only if the exact generation that authorized the operation is still active. */
    @Synchronized
    fun encryptForSession(
        data: ByteArray,
        peerID: String,
        expectedSession: AuthenticatedNoiseSession
    ): ByteArray {
        return try {
            core.encryptForSession(
                peerId = peerID,
                plaintext = data,
                expectedSession = CoreAuthenticatedNoiseSession(
                    remoteStaticKey = expectedSession.remoteStaticKey,
                    sessionToken = expectedSession.sessionToken
                ),
                nowMs = nowMsU64()
            )
        } catch (e: CryptoException) {
            throw mapCryptoException(peerID, e)
        }
    }

    /** Decrypt data under the live session or 30 s previous session slot. */
    fun decrypt(encryptedData: ByteArray, peerID: String): ByteArray =
        decryptWithSession(encryptedData, peerID).plaintext

    /**
     * Decrypt with the live session or, for a packet sent before the peer switched to it, with the
     * session it replaced. A failed attempt leaves both sessions' replay state unchanged.
     */
    @Synchronized
    fun decryptWithSession(encryptedData: ByteArray, peerID: String): NoiseDecryptionResult {
        val res = try {
            core.decryptWithSession(peerID, encryptedData, nowMsU64())
        } catch (e: CryptoException.SessionNotFound) {
            Log.e(TAG, "No session found for $peerID when trying to decrypt")
            throw IllegalStateException("No session found for $peerID", e)
        } catch (e: CryptoException.NotEstablished) {
            Log.e(TAG, "Session not established with $peerID when trying to decrypt")
            throw IllegalStateException("Session not established with $peerID", e)
        }
        return NoiseDecryptionResult(
            plaintext = res.plaintext,
            authenticatedSession = AuthenticatedNoiseSession(
                remoteStaticKey = res.authenticatedSession.remoteStaticKey,
                sessionToken = res.authenticatedSession.sessionToken
            )
        )
    }

    /** Check if session is established with [peerID]. */
    fun hasEstablishedSession(peerID: String): Boolean = core.hasEstablishedSession(peerID)

    /** Check if any primary or candidate session exists for [peerID]. */
    fun hasAnySession(peerID: String): Boolean = core.hasAnySession(peerID)

    /** True when a responder handshake with [peerID] is currently waiting for Message 3. */
    fun isAwaitingResponderHandshakeCompletion(peerID: String): Boolean =
        core.isAwaitingResponderHandshakeCompletion(peerID)

    /** Get session state for a peer (for UI state display). */
    fun getSessionState(peerID: String): NoiseSession.NoiseSessionState =
        when (core.sessionState(peerID)) {
            CoreNoiseSessionState.UNINITIALIZED -> NoiseSession.NoiseSessionState.Uninitialized
            CoreNoiseSessionState.HANDSHAKING -> NoiseSession.NoiseSessionState.Handshaking
            CoreNoiseSessionState.ESTABLISHED -> NoiseSession.NoiseSessionState.Established
        }

    /** Get remote static public key for a peer (if session established). */
    fun getRemoteStaticKey(peerID: String): ByteArray? =
        getAuthenticatedSession(peerID)?.remoteStaticKey

    @Synchronized
    fun getAuthenticatedSession(peerID: String): AuthenticatedNoiseSession? {
        val auth = core.authenticatedSession(peerID) ?: return null
        return AuthenticatedNoiseSession(auth.remoteStaticKey, auth.sessionToken)
    }

    /** Execute a state transition while preventing replacement/removal of the expected session. */
    @Synchronized
    fun withAuthenticatedSession(
        peerID: String,
        expectedSession: AuthenticatedNoiseSession,
        action: () -> Boolean
    ): Boolean {
        val current = getAuthenticatedSession(peerID) ?: return false
        if (current != expectedSession) return false
        return action()
    }

    /** Get handshake hash for channel binding (if session established). */
    fun getHandshakeHash(peerID: String): ByteArray? =
        getAuthenticatedSession(peerID)?.sessionToken

    /** Get sessions that need rekeying based on time or message count. */
    fun getSessionsNeedingRekey(): List<String> = core.sessionsNeedingRekey(nowMsU64())

    /** Get debug information. */
    fun getDebugInfo(): String = buildString {
        appendLine("=== Noise Session Manager Debug ===")
        appendLine("Active sessions: ${core.activeSessionCount()}")
        appendLine("Replacement candidates: ${core.replacementCandidateCount()}")
        appendLine("Previous sessions: ${core.previousSessionCount()}")
        appendLine("")
        if (sessionHandles.isNotEmpty()) {
            appendLine("Sessions:")
            sessionHandles.forEach { (peerID, _) ->
                appendLine("  $peerID: ${getSessionState(peerID)}")
            }
        }
    }

    /** Shutdown manager and clean up all sessions. */
    @Synchronized
    fun shutdown() {
        synchronized(sweepLock) {
            isShutdown = true
            pendingSweep?.cancel(false)
            pendingSweep = null
            sweepScheduler?.shutdownNow()
            sweepScheduler = null
        }
        core.clear()
        sessionHandles.clear()
        Log.d(TAG, "Noise session manager shut down")
    }

    private fun mapCryptoException(peerID: String, e: CryptoException): Exception = when (e) {
        is CryptoException.PeerIdentityMismatch -> NoiseSessionError.PeerIdentityMismatch(peerID, null)
        is CryptoException.SessionNotFound -> NoiseSessionError.SessionNotFound
        is CryptoException.NotEstablished -> NoiseSessionError.SessionNotEstablished
        is CryptoException.SessionGenerationChanged -> NoiseSessionError.SessionGenerationChanged
        is CryptoException.InvalidState -> NoiseSessionError.InvalidState
        is CryptoException.HandshakeFailed -> NoiseSessionError.HandshakeFailed
        else -> e
    }
}

/**
 * Session-related errors
 */
sealed class NoiseSessionError(message: String, cause: Throwable? = null) : Exception(message, cause) {
    object SessionNotFound : NoiseSessionError("Session not found")
    object SessionNotEstablished : NoiseSessionError("Session not established")
    object InvalidState : NoiseSessionError("Session in invalid state")
    object HandshakeFailed : NoiseSessionError("Handshake failed")
    object HandshakeTimeout : NoiseSessionError("Handshake timed out")
    object AlreadyEstablished : NoiseSessionError("Session already established")
    object SessionGenerationChanged : NoiseSessionError("Noise session generation changed")
    class PeerIdentityMismatch(claimedPeerID: String, derivedPeerID: String?) : NoiseSessionError(
        "Authenticated Noise key derives to ${derivedPeerID ?: "invalid"}, not claimed peer $claimedPeerID"
    )
}
