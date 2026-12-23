package com.bitchat.android.mesh

import android.content.Context
import com.bitchat.android.identity.SecureIdentityStateManager
import com.bitchat.android.model.AuthenticatedPeerState
import com.bitchat.android.model.PeerCapabilities
import com.bitchat.android.noise.AuthenticatedNoiseSession
import com.bitchat.core.AuthenticatedPeerStatePacket as CoreAuthenticatedPeerStatePacket
import com.bitchat.core.PeerStateCommitOutcome
import com.bitchat.core.PeerStateCoordinatorState as CorePeerStateCoordinatorState
import com.bitchat.core.PeerStateCoordinatorStatus
import com.bitchat.core.PeerStateInstallOutcome
import com.bitchat.core.PeerStateReceivePreflight
import com.bitchat.core.protocolValidateAuthenticatedPeerSession
import com.bitchat.core.publicKeyFingerprintHex
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

interface AuthenticatedPeerStateStore {
    fun load(fingerprint: String): AuthenticatedPeerState?
    fun persist(
        fingerprint: String,
        state: AuthenticatedPeerState,
        onCommitted: () -> Unit
    ): Boolean
    fun isPrivateMediaPinned(fingerprint: String): Boolean
}

class SecureAuthenticatedPeerStateStore(context: Context) : AuthenticatedPeerStateStore {
    private val identityState = SecureIdentityStateManager(context.applicationContext)

    override fun load(fingerprint: String): AuthenticatedPeerState? =
        identityState.getAuthenticatedPeerState(fingerprint)

    override fun persist(
        fingerprint: String,
        state: AuthenticatedPeerState,
        onCommitted: () -> Unit
    ): Boolean = identityState.storeAuthenticatedPeerState(fingerprint, state, onCommitted)

    override fun isPrivateMediaPinned(fingerprint: String): Boolean =
        identityState.isPrivateMediaCapable(fingerprint)
}

sealed interface AuthenticatedPeerStateStatus {
    data object Missing : AuthenticatedPeerStateStatus
    data object Awaiting : AuthenticatedPeerStateStatus
    data object TimedOut : AuthenticatedPeerStateStatus
    data class Proven(val state: AuthenticatedPeerState) : AuthenticatedPeerStateStatus
}

/**
 * Fresh, generation-scoped authenticated peer-state exchange for Noise payload 0x21.
 *
 * Session-binding validation, generation sequencing, idempotence/conflict rules, and status
 * transitions delegate to `bitchat-core`; Android owns the Noise lease, durable persistence,
 * and coroutine proof watchdog timer.
 */
class AuthenticatedPeerStateCoordinator(
    private val scope: CoroutineScope,
    private val authenticatedSessionProvider: (String) -> AuthenticatedNoiseSession?,
    private val withAuthenticatedSession: (
        String,
        AuthenticatedNoiseSession,
        () -> Boolean
    ) -> Boolean,
    private val store: AuthenticatedPeerStateStore,
    private val localStateProvider: () -> AuthenticatedPeerState,
    private val applyAuthenticatedState: (String, ByteArray, AuthenticatedPeerState) -> Unit,
    private val sendState: (String, AuthenticatedPeerState, AuthenticatedNoiseSession) -> Boolean,
    private val onResolution: (String) -> Unit,
    private val proofTimeoutMs: Long = 5_000L
) {
    private val lock = Any()
    private val core = CorePeerStateCoordinatorState()
    private val timeoutJobs = HashMap<String, Pair<ULong, Job>>()

    fun onSessionAuthenticated(
        peerID: String,
        authenticatedRemoteStatic: ByteArray,
        authenticatedSessionToken: ByteArray
    ) {
        if (protocolValidateAuthenticatedPeerSession(
                peerID,
                authenticatedRemoteStatic,
                authenticatedSessionToken
            ) == null
        ) return
        val authenticatedSession = AuthenticatedNoiseSession(
            authenticatedRemoteStatic.copyOf(),
            authenticatedSessionToken.copyOf()
        )
        ensureSession(peerID, authenticatedSession)
    }

    /** Install one watchdog/exchange for this exact live generation, without resetting it. */
    private fun ensureSession(
        peerID: String,
        authenticatedSession: AuthenticatedNoiseSession
    ) {
        val remoteStatic = authenticatedSession.remoteStaticKey
        val sessionToken = authenticatedSession.sessionToken
        if (protocolValidateAuthenticatedPeerSession(peerID, remoteStatic, sessionToken) == null) {
            return
        }
        // Ignore a delayed callback or policy snapshot if a later generation is already active.
        if (authenticatedSessionProvider(peerID) != authenticatedSession) return

        var installedGeneration: ULong? = null
        withAuthenticatedSession(peerID, authenticatedSession) {
            synchronized(lock) {
                when (val outcome = core.installOrGetSession(peerID, remoteStatic, sessionToken)) {
                    is PeerStateInstallOutcome.Installed -> {
                        timeoutJobs.remove(peerID)?.second?.cancel()
                        installedGeneration = outcome.generationSeq
                        true
                    }
                    else -> false
                }
            }
        }
        val generationSeq = installedGeneration ?: return

        // Emit for every authenticated generation/rekey. Failure does not relax the watchdog.
        runCatching { sendState(peerID, localStateProvider(), authenticatedSession) }

        val timeout = scope.launch {
            delay(proofTimeoutMs)
            val resolved = synchronized(lock) {
                core.markTimedOut(peerID, generationSeq)
            }
            if (resolved) onResolution(peerID)
        }
        synchronized(lock) {
            if (core.isGenerationAwaiting(peerID, generationSeq)) {
                timeoutJobs[peerID] = generationSeq to timeout
            } else {
                timeout.cancel()
            }
        }
    }

    /** Accept the first valid proof for this generation; repeated equal proofs are idempotent. */
    fun receive(
        peerID: String,
        state: AuthenticatedPeerState,
        decryptedSession: AuthenticatedNoiseSession
    ): Boolean {
        val remoteStatic = decryptedSession.remoteStaticKey
        val sessionToken = decryptedSession.sessionToken
        if (protocolValidateAuthenticatedPeerSession(peerID, remoteStatic, sessionToken) == null) {
            return false
        }
        val coreState = CoreAuthenticatedPeerStatePacket(
            capabilitiesRaw = state.capabilities.rawValue.toULong(),
            signingPublicKey = state.signingPublicKey
        )

        var shouldEcho = false
        val accepted = withAuthenticatedSession(peerID, decryptedSession) {
            synchronized(lock) {
                when (val preflight = core.preflightReceive(peerID, remoteStatic, sessionToken, coreState)) {
                    PeerStateReceivePreflight.Reject -> false
                    PeerStateReceivePreflight.AlreadyProvenIdempotent -> true
                    is PeerStateReceivePreflight.NeedsPersist -> {
                        try {
                            // Persist before publishing the replacement Ed key in memory, so a restart
                            // cannot reopen copied-static first-announce poisoning. The Noise manager
                            // lease prevents this generation from being replaced during the transition.
                            if (!store.persist(preflight.fingerprint, state) {
                                    // Publish while the persistence epoch lock is still held. A panic wipe
                                    // can therefore happen before both operations or after both, never between.
                                    applyAuthenticatedState(peerID, remoteStatic, state)
                                }
                            ) return@synchronized false

                            when (val committed = core.commitReceived(peerID, preflight.generationSeq, coreState)) {
                                PeerStateCommitOutcome.Rejected -> false
                                is PeerStateCommitOutcome.Committed -> {
                                    timeoutJobs.remove(peerID)?.second?.cancel()
                                    shouldEcho = committed.shouldEcho
                                    true
                                }
                            }
                        } catch (_: Exception) {
                            false
                        }
                    }
                }
            }
        }
        if (!accepted) return false
        if (shouldEcho) {
            runCatching { sendState(peerID, localStateProvider(), decryptedSession) }
        }
        onResolution(peerID)
        return true
    }

    fun status(
        peerID: String,
        authenticatedSession: AuthenticatedNoiseSession
    ): AuthenticatedPeerStateStatus {
        ensureSession(peerID, authenticatedSession)
        return synchronized(lock) {
            when (val status = core.status(
                peerID,
                authenticatedSession.remoteStaticKey,
                authenticatedSession.sessionToken
            )) {
                PeerStateCoordinatorStatus.Missing -> AuthenticatedPeerStateStatus.Missing
                PeerStateCoordinatorStatus.Awaiting -> AuthenticatedPeerStateStatus.Awaiting
                PeerStateCoordinatorStatus.TimedOut -> AuthenticatedPeerStateStatus.TimedOut
                is PeerStateCoordinatorStatus.Proven -> AuthenticatedPeerStateStatus.Proven(
                    AuthenticatedPeerState(
                        capabilities = PeerCapabilities(status.state.capabilitiesRaw.toLong()),
                        signingPublicKey = status.state.signingPublicKey
                    )
                )
            }
        }
    }

    fun persistedSigningKeyFor(noisePublicKey: ByteArray): ByteArray? {
        if (noisePublicKey.size != 32) return null
        return store.load(publicKeyFingerprintHex(noisePublicKey))?.signingPublicKey?.copyOf()
    }

    fun isPrivateMediaPinned(peerID: String): Boolean {
        val authenticatedSession = authenticatedSessionProvider(peerID) ?: return false
        return store.isPrivateMediaPinned(publicKeyFingerprintHex(authenticatedSession.remoteStaticKey))
    }

    fun clear(peerID: String) {
        synchronized(lock) {
            core.clear(peerID)
            timeoutJobs.remove(peerID)?.second?.cancel()
        }
    }
}
