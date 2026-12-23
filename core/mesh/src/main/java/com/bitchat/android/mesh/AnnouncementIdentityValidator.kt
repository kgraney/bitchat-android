package com.bitchat.android.mesh

import com.bitchat.android.model.IdentityAnnouncement
import com.bitchat.android.protocol.BinaryProtocol
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.util.AppConstants
import com.bitchat.core.protocolPreflightAnnouncementIdentity

/** Canonical, side-effect-free preflight for a self-signed mesh announcement via `bitchat-core`. */
object AnnouncementIdentityValidator {
    /**
     * Clock skew tolerated on a signed announcement. Shared with [SecurityManager] so no packet
     * type is held to a stricter future bound than the announcement that admits the peer.
     */
    const val MAX_CLOCK_SKEW_MS = 10 * 60 * 1_000L

    /**
     * Historical key-bearing announcements carried over local sync (`TTL = 0`) or restored from
     * the local 6-hour public archive remain acceptable for the 6-hour message window plus one
     * stale-peer grace interval so a peer's final announcement never expires minutes before its
     * last public message.
     */
    const val HISTORICAL_MAX_AGE_MS =
        BroadcastPacketPolicy.PUBLIC_MESSAGE_MAX_AGE_MS + AppConstants.Mesh.STALE_PEER_TIMEOUT_MS

    fun verify(
        packet: BitchatPacket,
        claimedPeerID: String,
        nowMs: Long = System.currentTimeMillis(),
        allowHistorical: Boolean = false,
        verifyEd25519: (signature: ByteArray, data: ByteArray, publicKey: ByteArray) -> Boolean
    ): IdentityAnnouncement? {
        if (nowMs < 0L) return null
        val signature = packet.signature ?: return null
        val preflight = protocolPreflightAnnouncementIdentity(
            packet = BinaryProtocol.toCorePacket(packet),
            claimedPeerId = claimedPeerID,
            nowMs = nowMs.toULong(),
            allowHistorical = allowHistorical
        ) ?: return null
        val announcement = IdentityAnnouncement.fromCore(preflight.announcement)
        val signingPreimages = BinaryProtocol.signingPreimagesForVerification(packet)
            .ifEmpty { listOf(preflight.canonicalSigningBytes) }
        return if (signingPreimages.any { preimage ->
                verifyEd25519(signature, preimage, announcement.signingPublicKey)
            }
        ) {
            announcement
        } else {
            null
        }
    }
}
