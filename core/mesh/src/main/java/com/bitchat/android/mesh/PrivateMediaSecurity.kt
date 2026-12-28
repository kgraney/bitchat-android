package com.bitchat.android.mesh

import com.bitchat.android.model.PeerCapabilities
import com.bitchat.android.noise.AuthenticatedNoiseSession
import com.bitchat.core.PeerStateProofStatus
import com.bitchat.core.PrivateMediaSendDecision
import com.bitchat.core.protocolEvaluatePrivateMediaSendPolicy

sealed interface PrivateMediaPolicyDecision {
    data class Encrypted(
        val authenticatedSession: AuthenticatedNoiseSession
    ) : PrivateMediaPolicyDecision
    data object RequiresLegacyConsent : PrivateMediaPolicyDecision
    data object NeedsHandshake : PrivateMediaPolicyDecision
    data object AwaitingPeerState : PrivateMediaPolicyDecision
    data class Blocked(val reason: String) : PrivateMediaPolicyDecision
}

/**
 * Binds an advertised private-media capability to a live Noise remote-static
 * key and persists an HSTS-style pin by that authenticated key's SHA-256
 * fingerprint. Announcements alone can never create a pin.
 *
 * Send-admission decisions are evaluated by shared Rust `bitchat-core`
 * (`protocolEvaluatePrivateMediaSendPolicy`, formally verified with Kani).
 */
class PrivateMediaSecurityController(
    private val authenticatedSessionProvider: (String) -> AuthenticatedNoiseSession?,
    private val peerStateStatusProvider: (
        String,
        AuthenticatedNoiseSession
    ) -> AuthenticatedPeerStateStatus,
    private val isPrivateMediaPinned: (String) -> Boolean
) {
    fun sendPolicy(peerID: String): PrivateMediaPolicyDecision {
        val authenticatedSession = authenticatedSessionProvider(peerID)
            ?.takeIf { it.remoteStaticKey.size == 32 && it.sessionToken.size == 32 }
        if (authenticatedSession == null) {
            protocolEvaluatePrivateMediaSendPolicy(
                hasValidAuthenticatedSession = false,
                peerStateStatus = PeerStateProofStatus.Missing,
                isPrivateMediaPinned = false
            )
            return PrivateMediaPolicyDecision.NeedsHandshake
        }

        val coreStatus = when (val status = peerStateStatusProvider(peerID, authenticatedSession)) {
            AuthenticatedPeerStateStatus.Missing -> PeerStateProofStatus.Missing
            AuthenticatedPeerStateStatus.Awaiting -> PeerStateProofStatus.Awaiting
            AuthenticatedPeerStateStatus.TimedOut -> PeerStateProofStatus.TimedOut
            is AuthenticatedPeerStateStatus.Proven -> PeerStateProofStatus.Proven(
                supportsPrivateMedia = status.state.capabilities.contains(PeerCapabilities.PRIVATE_MEDIA)
            )
        }
        val needsPinCheck = coreStatus is PeerStateProofStatus.TimedOut ||
            (coreStatus is PeerStateProofStatus.Proven && !coreStatus.supportsPrivateMedia)
        val pinned = if (needsPinCheck) isPrivateMediaPinned(peerID) else false

        return when (
            protocolEvaluatePrivateMediaSendPolicy(
                hasValidAuthenticatedSession = true,
                peerStateStatus = coreStatus,
                isPrivateMediaPinned = pinned
            )
        ) {
            PrivateMediaSendDecision.NEEDS_HANDSHAKE -> PrivateMediaPolicyDecision.NeedsHandshake
            PrivateMediaSendDecision.AWAITING_PEER_STATE -> PrivateMediaPolicyDecision.AwaitingPeerState
            PrivateMediaSendDecision.ENCRYPTED -> PrivateMediaPolicyDecision.Encrypted(authenticatedSession)
            PrivateMediaSendDecision.REQUIRES_LEGACY_CONSENT -> PrivateMediaPolicyDecision.RequiresLegacyConsent
            PrivateMediaSendDecision.BLOCKED_PINNED_UNSUPPORTED -> PrivateMediaPolicyDecision.Blocked(
                "Encrypted private media was previously pinned, but this session proved no support; send blocked"
            )
            PrivateMediaSendDecision.BLOCKED_PINNED_TIMED_OUT -> PrivateMediaPolicyDecision.Blocked(
                "Encrypted private media was previously pinned, but this session did not provide authenticated peer state"
            )
        }
    }
}
