package com.bitchat.android.sync

import android.content.Context
import com.bitchat.android.mesh.BroadcastPacketPolicy
import com.bitchat.android.mesh.PeerManager
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.MessageAuthor
import com.bitchat.android.model.IdentityAnnouncement
import com.bitchat.android.model.PeerNickname
import com.bitchat.android.protocol.BinaryProtocol
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.services.AppStateStore
import com.bitchat.android.spam.SpamFilter
import com.bitchat.android.util.toHexString
import com.bitchat.core.GossipArchiveAuthenticatedKeyFfi
import com.bitchat.core.GossipArchivePeerKeysFfi
import com.bitchat.core.GossipArchiveRestoreInputFfi
import com.bitchat.core.protocolValidateRestoredGossipArchive
import java.util.Date

/**
 * Fail-closed validator and silent UI hydrator for the local 6-hour public message archive.
 *
 * Verifies every restored announcement and public message signature before anything enters
 * [GossipSyncManager] or [AppStateStore.publicMessages], filters blocked peers, records offline
 * historical sender keys in [PeerManager] without marking departed peers online, and hydrates
 * `#mesh` chronologically without triggering notifications, sounds, or mention alerts.
 */
class GossipArchiveRestoreCoordinator(
    private val myPeerID: String,
    private val peerManager: PeerManager,
    private val localSigningPublicKeyProvider: () -> ByteArray?,
    private val localNicknameProvider: () -> String,
    private val authenticatedSigningKeyProvider: (noisePublicKey: ByteArray) -> ByteArray?,
    private val blockedFingerprintsProvider: () -> Set<String>,
    private val spamFilterCheck: ((BitchatMessage) -> Boolean)? = null,
    private val hydrateMessages: (List<BitchatMessage>) -> Unit = AppStateStore::restorePublicMessages,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) : GossipSyncManager.ArchiveRestoreHandler {

    private val myPeerKey = myPeerID.lowercase()

    override fun validateRestoredArchive(
        snapshot: GossipMessageArchive.ArchiveSnapshot
    ): GossipMessageArchive.ArchiveSnapshot {
        if (snapshot.messages.isEmpty()) {
            return GossipMessageArchive.ArchiveSnapshot(emptyList(), emptyList())
        }

        val now = clockMs().coerceAtLeast(0L)
        val blockedFingerprints = try {
            blockedFingerprintsProvider().toList()
        } catch (_: Exception) {
            emptyList()
        }

        val senderIds = LinkedHashSet<String>()
        snapshot.announcements.forEach { senderIds.add(it.senderID.toHexString().lowercase()) }
        snapshot.messages.forEach { senderIds.add(it.senderID.toHexString().lowercase()) }

        val livePeers = ArrayList<GossipArchivePeerKeysFfi>()
        val historicalPeers = ArrayList<GossipArchivePeerKeysFfi>()
        for (sender in senderIds) {
            peerManager.getPeerInfo(sender)?.let { peer ->
                livePeers += GossipArchivePeerKeysFfi(
                    peerIdHex = sender,
                    noisePublicKey = peer.noisePublicKey,
                    signingPublicKey = peer.signingPublicKey
                )
            }
            peerManager.getHistoricalPeerInfo(sender)?.let { peer ->
                historicalPeers += GossipArchivePeerKeysFfi(
                    peerIdHex = sender,
                    noisePublicKey = peer.noisePublicKey,
                    signingPublicKey = peer.signingPublicKey
                )
            }
        }

        val authenticatedSigningKeys = ArrayList<GossipArchiveAuthenticatedKeyFfi>()
        for (packet in snapshot.announcements) {
            val noiseKey = IdentityAnnouncement.decode(packet.payload)?.noisePublicKey ?: continue
            val signingKey = authenticatedSigningKeyProvider(noiseKey) ?: continue
            authenticatedSigningKeys += GossipArchiveAuthenticatedKeyFfi(
                noisePublicKey = noiseKey,
                signingPublicKey = signingKey
            )
        }

        val plan = protocolValidateRestoredGossipArchive(
            GossipArchiveRestoreInputFfi(
                myPeerIdHex = myPeerKey,
                localSigningPublicKey = localSigningPublicKeyProvider(),
                messages = snapshot.messages.map(BinaryProtocol::toCorePacket),
                announcements = snapshot.announcements.map(BinaryProtocol::toCorePacket),
                blockedFingerprints = blockedFingerprints,
                livePeers = livePeers,
                historicalPeers = historicalPeers,
                authenticatedSigningKeys = authenticatedSigningKeys,
                nowMs = now.toULong()
            )
        )

        return GossipMessageArchive.ArchiveSnapshot(
            messages = plan.validMessages.map(BinaryProtocol::fromCorePacket),
            announcements = plan.validAnnouncements.map { BinaryProtocol.fromCorePacket(it.packet) }
        )
    }

    override fun onPublicMessagesRestored(snapshot: GossipMessageArchive.ArchiveSnapshot) {
        if (snapshot.messages.isEmpty()) return

        val decodedAnnounces = HashMap<String, IdentityAnnouncement>()
        for (packet in snapshot.announcements) {
            if (packet.timestamp > Long.MAX_VALUE.toULong()) continue
            val sender = packet.senderID.toHexString()
            val announcement = IdentityAnnouncement.decode(packet.payload) ?: continue
            decodedAnnounces[sender] = announcement
            if (sender != myPeerKey) {
                val persistedSigningKey = authenticatedSigningKeyProvider(announcement.noisePublicKey)
                val matchesAuthenticatedSigningKey = persistedSigningKey != null &&
                    persistedSigningKey.contentEquals(announcement.signingPublicKey)
                peerManager.recordHistoricalPeerFromVerifiedAnnouncement(
                    peerID = sender,
                    nickname = PeerNickname.orAnonymous(announcement.nickname, sender),
                    noisePublicKey = announcement.noisePublicKey,
                    signingPublicKey = announcement.signingPublicKey,
                    announcedAtMs = packet.timestamp.toLong(),
                    fromLivePeer = true,
                    forceReplace = matchesAuthenticatedSigningKey
                )
            }
        }

        val ownNickname = try {
            localNicknameProvider().ifBlank { myPeerID }
        } catch (_: Exception) {
            myPeerID
        }

        val orderedPackets = snapshot.messages.sortedWith(
            compareBy<BitchatPacket> { it.timestamp }
                .thenBy { PacketIdUtil.computeIdBytes(it).toHexString() }
        )

        // Evaluate restored 6-hour archive messages against an isolated one-shot filter with a
        // 6-hour backdate window instead of widening the global live SpamFilter.shared clamp.
        val effectiveSpamFilterCheck: (BitchatMessage) -> Boolean =
            spamFilterCheck ?: createArchiveSpamFilterCheck()

        val projected = ArrayList<BitchatMessage>(orderedPackets.size)
        for (packet in orderedPackets) {
            if (packet.timestamp > Long.MAX_VALUE.toULong()) continue
            val sender = packet.senderID.toHexString()
            val senderName = if (sender == myPeerKey) {
                ownNickname
            } else {
                PeerNickname.clean(decodedAnnounces[sender]?.nickname)
                    ?: peerManager.getPeerNickname(sender)?.takeIf { it.isNotBlank() }
                    ?: peerManager.getHistoricalPeerInfo(sender)?.nickname?.takeIf { it.isNotBlank() }
                    ?: PeerNickname.orAnonymous(null, sender)
            }
            val message = BitchatMessage(
                id = PacketIdUtil.computeIdHex(packet).uppercase(),
                sender = senderName,
                content = String(packet.payload, Charsets.UTF_8),
                senderPeerID = sender,
                timestamp = Date(packet.timestamp.toLong()),
                author = if (sender == myPeerKey) MessageAuthor.Me else MessageAuthor.Other
            )
            if (sender != myPeerKey && effectiveSpamFilterCheck(message)) continue
            projected.add(message)
        }

        if (projected.isNotEmpty()) {
            hydrateMessages(projected)
        }
    }

    private fun createArchiveSpamFilterCheck(): (BitchatMessage) -> Boolean {
        if (!SpamFilter.shared.enabled) {
            return { false }
        }
        val archiveFilter = SpamFilter(
            config = SpamFilter.shared.config.copy(
                maxBackdateMs = BroadcastPacketPolicy.PUBLIC_MESSAGE_MAX_AGE_MS
            ),
            clock = clockMs
        )
        archiveFilter.debugBypass = SpamFilter.shared.debugBypass
        return { message ->
            runCatching {
                archiveFilter.shouldHide(message, SpamFilter.meshSenderKey(message))
            }.getOrDefault(false)
        }
    }

    companion object {
        private const val PREFS_NAME = "bitchat_prefs"
        private const val BLOCKED_USERS_KEY = "blocked_users"

        fun loadBlockedFingerprints(context: Context): Set<String> = try {
            context.applicationContext
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getStringSet(BLOCKED_USERS_KEY, emptySet())
                ?.toSet()
                ?: emptySet()
        } catch (_: Exception) {
            emptySet()
        }
    }
}
