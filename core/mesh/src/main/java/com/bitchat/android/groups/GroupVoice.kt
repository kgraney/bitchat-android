package com.bitchat.android.groups

import com.bitchat.android.features.voice.LiveVoiceTarget
import com.bitchat.android.mesh.GroupVoiceRoute
import com.bitchat.core.groupVoiceAllowsDownloadWithoutFavorite
import com.bitchat.core.groupVoiceListenerCounts
import com.bitchat.core.groupVoiceRoute

/**
 * Who may speak live into a group, and who hears it.
 *
 * Live voice is not sealed with the group key. Each frame goes to every member in range over their
 * own Noise session, naming the group, so both ends check membership against their own copy of it.
 * Routing, download admission, and internet-listener accounting delegate to `bitchat-core`.
 */
object GroupVoice {
    /** Where a frame from [senderFingerprint] belongs, or null if they may not speak there. */
    fun route(
        groups: List<BitchatGroup>,
        groupID: ByteArray,
        senderFingerprint: String,
        isBlocked: (fingerprint: String) -> Boolean
    ): GroupVoiceRoute? {
        val blocked = if (isBlocked(senderFingerprint)) listOf(senderFingerprint) else emptyList()
        val plan = groupVoiceRoute(
            groups = groups.map { it.toCore() },
            groupId = groupID,
            senderFingerprint = senderFingerprint,
            blockedFingerprints = blocked
        ) ?: return null
        return GroupVoiceRoute(
            conversationID = plan.conversationId,
            groupName = plan.groupName,
            senderNickname = plan.senderNickname
        )
    }

    /** Whether a walkie-talkie message may be downloaded from a member who is no favorite. */
    fun allowsDownloadWithoutFavorite(
        isUnsolicitedGroup: Boolean,
        isWalkieTunedToGroup: Boolean
    ): Boolean = groupVoiceAllowsDownloadWithoutFavorite(isUnsolicitedGroup, isWalkieTunedToGroup)

    /** Mesh peer IDs of the other members in range with a session, by fingerprint. */
    fun listeners(
        group: BitchatGroup,
        ownFingerprint: String?,
        connectedPeerID: (fingerprint: String) -> String?
    ): Map<String, String> = group.members
        .filter { it.fingerprint != ownFingerprint }
        .mapNotNull { member -> connectedPeerID(member.fingerprint)?.let { member.fingerprint to it } }
        .toMap()

    /** Other members reachable over Nostr right now. */
    fun internetListenerCount(
        group: BitchatGroup,
        ownFingerprint: String?,
        isNostrConnected: Boolean,
        nostrPubkeyHex: (GroupMember) -> String?
    ): Int {
        if (!isNostrConnected) return 0
        val reachableNostr = group.members
            .filter { nostrPubkeyHex(it) != null }
            .map { it.fingerprint }
        return groupVoiceListenerCounts(
            group = group.toCore(),
            ownFingerprint = ownFingerprint,
            isNostrConnected = true,
            reachableNostrFingerprints = reachableNostr,
            connectedMeshFingerprints = emptyList()
        ).internetCount.toInt()
    }

    /** Other members reachable only over Nostr (not on the mesh) right now. */
    fun internetOnlyListenerCount(
        group: BitchatGroup,
        ownFingerprint: String?,
        isNostrConnected: Boolean,
        nostrPubkeyHex: (GroupMember) -> String?,
        connectedPeerID: (fingerprint: String) -> String?
    ): Int {
        if (!isNostrConnected) return 0
        val reachableNostr = group.members
            .filter { nostrPubkeyHex(it) != null }
            .map { it.fingerprint }
        val connectedMesh = group.members
            .filter { connectedPeerID(it.fingerprint) != null }
            .map { it.fingerprint }
        return groupVoiceListenerCounts(
            group = group.toCore(),
            ownFingerprint = ownFingerprint,
            isNostrConnected = true,
            reachableNostrFingerprints = reachableNostr,
            connectedMeshFingerprints = connectedMesh
        ).internetOnlyCount.toInt()
    }
}

/**
 * Speaks one hold into a group. The [listeners] are the members in range when it began, as on iOS.
 * Someone removed meanwhile hears no more of it, and once we are out of the group nobody does.
 */
class GroupLiveVoiceTarget(
    override val groupID: ByteArray,
    /** Mesh peer IDs by fingerprint. */
    private val listeners: Map<String, String>,
    /** The group as it is now, or null once we left it. */
    private val currentGroup: () -> BitchatGroup?,
    private val sendFrame: (peerID: String, packet: ByteArray) -> Unit
) : LiveVoiceTarget {
    override fun send(packet: ByteArray) {
        val group = currentGroup() ?: return
        listeners.forEach { (fingerprint, peerID) ->
            if (group.isMember(fingerprint)) sendFrame(peerID, packet)
        }
    }
}
