package com.bitchat.android.mesh

import com.bitchat.core.LinkAuthState as CoreLinkAuthState
import com.bitchat.core.RevalidationReservation as CoreRevalidationReservation

/**
 * Per-link Noise authentication state for direct transport links, backed by shared Rust
 * `bitchat-core` (`LinkAuthState`) to guarantee identical behavior across Android and iOS.
 *
 * A peer-level Noise session can outlive the physical link that established it, for example when
 * the peer restarts and loses its keys while this side still holds the old session. This state
 * records the exact direct link each handshake completed on, so that a verified direct ANNOUNCE
 * on a link that no current proof covers can revalidate the cached session with a fresh
 * handshake. Attempts are bounded to one per link per [minimumRetryIntervalMs]; link IDs are
 * unique per connection, so a reconnect is a new link and permits one fresh attempt.
 */
class NoiseLinkAuthState(
    private val minimumRetryIntervalMs: Long = MINIMUM_RETRY_INTERVAL_MS
) {
    /**
     * In-flight revalidation reservation returned by [reserveRevalidation]. Callers that end up
     * not starting or not transmitting a reconnect handshake pass it to [releaseRevalidation] so
     * the link's cooldown is not consumed by a skipped or failed attempt.
     */
    class RevalidationReservation internal constructor(
        internal val core: CoreRevalidationReservation
    ) {
        internal val linkID: String get() = core.linkId
        internal val peerID: String get() = core.peerId
        internal val timestampMs: Long get() = core.timestampMs.toLong()
        internal val previousPeerID: String? get() = core.previousPeerId
        internal val previousTimestampMs: Long? get() = core.previousTimestampMs?.toLong()
    }

    private val core = CoreLinkAuthState(minimumRetryIntervalMs.coerceAtLeast(0L).toULong())

    /** Record that [peerID]'s current session completed its handshake on this exact link. */
    fun markAuthenticated(linkID: String, relayAddress: String, peerID: String) {
        core.markAuthenticated(linkID, relayAddress, peerID)
    }

    fun isAuthenticated(linkID: String, peerID: String): Boolean =
        core.isAuthenticated(linkID, peerID)

    /** Forget a link's proof and revalidation attempts, for example after it disconnected. */
    fun retireLink(linkID: String) {
        core.retireLink(linkID)
    }

    /**
     * Forget link proofs belonging to [peerID]'s previous session generation without clearing
     * active per-link revalidation rate limits.
     */
    fun retirePeerProofs(peerID: String) {
        core.retirePeerProofs(peerID)
    }

    /** Forget every proof and revalidation attempt owned by a departed peer. */
    fun retireLinks(ownedBy: String) {
        core.retireLinksOwnedBy(ownedBy)
    }

    fun removeAll() {
        core.clearAllIncludingCooldowns()
    }

    /** Rate-limits link rebinding containment for [linkID] via `bitchat-core`. */
    fun permitRebind(
        linkID: String,
        nowMs: Long = System.currentTimeMillis(),
        cooldownMs: Long = minimumRetryIntervalMs
    ): Boolean = core.permitRebind(
        linkUuid = linkID,
        nowMs = nowMs.coerceAtLeast(0L).toULong(),
        cooldownMs = cooldownMs.coerceAtLeast(0L).toULong()
    )

    /** Rate-limits redundant dual-role link retirement for [peerID] via `bitchat-core`. */
    fun permitRedundantRetirement(
        peerID: String,
        nowMs: Long = System.currentTimeMillis(),
        cooldownMs: Long = minimumRetryIntervalMs
    ): Boolean = core.permitRedundantRetirement(
        peerId = peerID,
        nowMs = nowMs.coerceAtLeast(0L).toULong(),
        cooldownMs = cooldownMs.coerceAtLeast(0L).toULong()
    )

    /**
     * Reserve a revalidation attempt when a verified direct ANNOUNCE from [peerID] on [linkID]
     * warrants revalidating the cached session. Returns null when no revalidation should run.
     *
     * Evaluates [isCurrentPeerLink] outside any lock so callers never invoke transport state
     * lookups while holding the [NoiseLinkAuthState] monitor or Rust mutex.
     *
     * @param isCurrentPeerLink whether a recorded link is still connected and bound to the peer.
     */
    fun reserveRevalidation(
        linkID: String,
        peerID: String,
        hasEstablishedSession: Boolean,
        nowMs: Long,
        isCurrentPeerLink: (linkID: String, relayAddress: String, peerID: String) -> Boolean
    ): RevalidationReservation? {
        if (!hasEstablishedSession) return null
        if (core.isAuthenticated(linkID, peerID)) return null
        val candidates = core.authenticatedLinksForPeer(peerID)
        val coveringLinkID = candidates.firstOrNull { candidate ->
            isCurrentPeerLink(candidate.linkId, candidate.relayAddress, peerID)
        }?.linkId
        val reservation = core.reserveRevalidation(
            linkId = linkID,
            peerId = peerID,
            hasEstablishedSession = hasEstablishedSession,
            coveringLinkId = coveringLinkID,
            nowMs = nowMs.coerceAtLeast(0L).toULong()
        ) ?: return null
        return RevalidationReservation(reservation)
    }

    /**
     * Release an unused [reservation] (for example when a replacement handshake was already in
     * progress or the packet could not be broadcast), restoring any earlier attempt timestamp.
     */
    fun releaseRevalidation(reservation: RevalidationReservation) {
        core.releaseRevalidation(reservation.core)
    }

    /**
     * Convenience wrapper for callers and tests that immediately commit a revalidation attempt.
     */
    fun shouldRevalidate(
        linkID: String,
        peerID: String,
        hasEstablishedSession: Boolean,
        nowMs: Long,
        isCurrentPeerLink: (linkID: String, relayAddress: String, peerID: String) -> Boolean
    ): Boolean = reserveRevalidation(
        linkID = linkID,
        peerID = peerID,
        hasEstablishedSession = hasEstablishedSession,
        nowMs = nowMs,
        isCurrentPeerLink = isCurrentPeerLink
    ) != null

    companion object {
        const val MINIMUM_RETRY_INTERVAL_MS = 60_000L
    }
}
