package com.bitchat.android.groups

import com.bitchat.core.DepartedGroupEpoch
import com.bitchat.core.GroupRegistry
import com.bitchat.core.GroupRegistryRecordFfi
import com.bitchat.core.GroupRegistrySnapshotFfi
import com.bitchat.core.GroupUpsertOutcomeFfi
import com.bitchat.core.PendingKeyDeliveryEntry
import com.bitchat.core.PendingKeyDeliveryKind
import com.bitchat.core.VerifiedMemberNostrBindingEntry
import java.security.SecureRandom
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** How a member should receive the current group state. */
internal enum class PendingState { INVITE, KEY_UPDATE }

/** A Nostr key whose ownership a member proved with both of their keys. */
internal data class VerifiedRoute(val signingKeyHex: String, val nostrPubkeyHex: String)

/** Everything kept for one group. */
internal data class GroupRecord(
    val group: BitchatGroup,
    val key: GroupKey,
    /** Someone else added us and we have not written to the group yet. Counts towards a quota. */
    val isUnsolicited: Boolean = false,
    /** Joined but never opened, so the conversation list can point it out. */
    val isUnseen: Boolean = false,
    /** Members who are still owed the current state, by fingerprint. */
    val pending: Map<String, PendingState> = emptyMap(),
    val verifiedRoutes: Map<String, VerifiedRoute> = emptyMap(),
    /** When this device created or joined the group. Zero for groups stored before this existed. */
    val addedAtMs: Long = 0
)

/** Group key with value equality. */
internal class GroupKey(val bytes: ByteArray) : Comparable<GroupKey> {
    init {
        require(bytes.size == BitchatGroup.KEY_LENGTH)
    }

    override fun equals(other: Any?) = other is GroupKey && bytes.contentEquals(other.bytes)
    override fun hashCode() = bytes.contentHashCode()
    override fun toString() = "GroupKey"

    /** Unsigned lexicographic order, which settles concurrent rotations the same way on iOS. */
    override fun compareTo(other: GroupKey): Int {
        for (index in bytes.indices) {
            val difference = (bytes[index].toInt() and 0xff) - (other.bytes[index].toInt() and 0xff)
            if (difference != 0) return difference
        }
        return 0
    }
}

internal data class GroupSnapshot(
    /** By conversation ID. */
    val records: Map<String, GroupRecord> = emptyMap(),
    /** Last epoch of groups we left or were removed from. Older states cannot bring them back. */
    val departedEpochs: Map<String, Long> = emptyMap()
)

/**
 * Durable record of the private groups on this device, backed by shared Rust `bitchat-core`'s
 * [GroupRegistry] for well-formedness validation, quotas, departed-epoch replay floors,
 * epoch rotation, sticky invite tracking, and verified-route collision protection.
 *
 * Each change is written to the vault as one snapshot before it becomes visible. Keys, rosters and
 * pending deliveries therefore never disagree after a crash. Calls that change anything must come
 * from one thread at a time; [GroupRuntime] provides it. The flows may be read from anywhere.
 */
class GroupStore internal constructor(
    private val vault: GroupVault,
    private val nowMs: () -> Long = System::currentTimeMillis
) {
    private val random = SecureRandom()
    private val registry = GroupRegistry()

    @Volatile
    private var snapshot = GroupSnapshot()

    @Volatile
    var isReady = false
        private set

    private val _groups = MutableStateFlow<List<BitchatGroup>>(emptyList())
    val groups: StateFlow<List<BitchatGroup>> = _groups.asStateFlow()

    private val _unseenGroupIDs = MutableStateFlow<Set<String>>(emptySet())
    /** Conversation IDs of groups we were added to and have not opened. */
    val unseenGroupIDs: StateFlow<Set<String>> = _unseenGroupIDs.asStateFlow()

    private val _groupAddedAtMs = MutableStateFlow<Map<String, Long>>(emptyMap())
    /** When each group was created or joined here, by conversation ID. Zero if not known. */
    val groupAddedAtMs: StateFlow<Map<String, Long>> = _groupAddedAtMs.asStateFlow()

    /** Returns false while the key store is unavailable. Safe to call again. */
    fun load(): Boolean {
        if (isReady) return true
        val restored = when (val contents = vault.load()) {
            is GroupVault.Contents.Data -> GroupStorageCoding.decodeGroups(contents.bytes)
            GroupVault.Contents.Empty -> GroupSnapshot()
            GroupVault.Contents.Unavailable -> return false
        }
        registry.wipe()
        registry.importSnapshot(restored.toCore())
        isReady = true
        publish(registry.exportSnapshot().toAndroid())
        return true
    }

    fun group(conversationID: String): BitchatGroup? = record(conversationID)?.group

    internal fun record(conversationID: String): GroupRecord? = snapshot.records[conversationID]

    internal val records: Collection<GroupRecord> get() = snapshot.records.values

    internal fun departedEpoch(conversationID: String): Long? =
        snapshot.departedEpochs[conversationID]

    internal fun create(name: String, creator: GroupMember): GroupRecord? {
        if (!isReady) return null
        val group = BitchatGroup(
            randomBytes(BitchatGroup.GROUP_ID_LENGTH),
            name.trim(),
            epoch = 1,
            listOf(creator),
            creator.fingerprint
        )
        return mutateRegistry {
            val outcome = registry.upsert(
                group = group.toCore(),
                key = newKey().bytes,
                isUnsolicited = false,
                addedAtMs = nowMs()
            )
            if (outcome == GroupUpsertOutcomeFfi.INSERTED || outcome == GroupUpsertOutcomeFfi.UPDATED) {
                registry.recordByGroupId(group.groupID)?.toAndroid()
            } else {
                null
            }
        }
    }

    /**
     * Moves a group to the next epoch with a fresh key and a new roster. Everyone except
     * [ownFingerprint] is recorded as owed the new state in the same write.
     */
    internal fun rotate(
        conversationID: String,
        members: List<GroupMember>,
        admins: List<String>,
        ownFingerprint: String,
        invited: Set<String> = emptySet()
    ): GroupRecord? {
        if (!isReady) return null
        val groupID = GroupIds.groupID(conversationID) ?: return null
        return mutateRegistry {
            registry.rotateKey(
                groupId = groupID,
                newKey = newKey().bytes,
                members = members.map { it.toCore() },
                adminFingerprints = admins,
                ownFingerprint = ownFingerprint,
                invitedFingerprints = invited.toList(),
                crewModeEnabled = null
            )?.toAndroid()
        }
    }

    /** Stores a state whose signature and authority the caller has checked. */
    internal fun accept(group: BitchatGroup, key: GroupKey): GroupRecord? {
        if (!isReady) return null
        return mutateRegistry {
            val outcome = registry.upsert(
                group = group.toCore(),
                key = key.bytes,
                isUnsolicited = true,
                addedAtMs = nowMs()
            )
            if (outcome == GroupUpsertOutcomeFfi.INSERTED || outcome == GroupUpsertOutcomeFfi.UPDATED) {
                registry.recordByGroupId(group.groupID)?.toAndroid()
            } else {
                null
            }
        }
    }

    internal fun markSeen(conversationID: String): GroupRecord? {
        if (!isReady) return null
        val groupID = GroupIds.groupID(conversationID) ?: return null
        val current = record(conversationID) ?: return null
        if (!current.isUnseen) return current
        return mutateRegistry {
            if (registry.markSeen(groupID)) registry.recordByGroupId(groupID)?.toAndroid() else null
        }
    }

    internal fun markParticipated(conversationID: String): GroupRecord? {
        if (!isReady) return null
        val groupID = GroupIds.groupID(conversationID) ?: return null
        val current = record(conversationID) ?: return null
        if (!current.isUnsolicited) return current
        return mutateRegistry {
            if (registry.markParticipated(groupID)) registry.recordByGroupId(groupID)?.toAndroid() else null
        }
    }

    internal fun recordPendingKeyDeliveries(
        conversationID: String,
        fingerprints: Collection<String>,
        kind: PendingState,
        epoch: Long
    ): GroupRecord? {
        if (!isReady || fingerprints.isEmpty()) return record(conversationID)
        val groupID = GroupIds.groupID(conversationID) ?: return null
        val current = record(conversationID) ?: return null
        val deliveries = fingerprints.map { fp ->
            com.bitchat.core.PendingKeyDeliveryInput(
                fingerprint = fp,
                kind = when (kind) {
                    PendingState.INVITE -> com.bitchat.core.PendingKeyDeliveryKind.INVITE
                    PendingState.KEY_UPDATE -> com.bitchat.core.PendingKeyDeliveryKind.KEY_UPDATE
                }
            )
        }
        return mutateRegistry {
            if (registry.recordPendingKeyDeliveries(groupID, deliveries, epoch.coerceAtLeast(0L).toUInt())) {
                registry.recordByGroupId(groupID)?.toAndroid()
            } else {
                null
            }
        } ?: current
    }

    internal fun clearPendingKeyDeliveries(
        conversationID: String,
        fingerprints: Collection<String>
    ): GroupRecord? {
        if (!isReady || fingerprints.isEmpty()) return record(conversationID)
        val groupID = GroupIds.groupID(conversationID) ?: return null
        val current = record(conversationID) ?: return null
        if (fingerprints.none { it in current.pending }) return current
        return mutateRegistry {
            val cleared = registry.clearPendingKeyDeliveries(groupID, fingerprints.toList())
            if (cleared > 0u) registry.recordByGroupId(groupID)?.toAndroid() else null
        } ?: current
    }

    internal fun update(
        conversationID: String,
        transform: (GroupRecord) -> GroupRecord
    ): GroupRecord? {
        if (!isReady) return null
        val current = record(conversationID) ?: return null
        val updated = transform(current)
        if (updated == current) return updated
        val previous = registry.exportSnapshot()
        val updatedCore = updated.toCore()
        val nextCore = GroupRegistrySnapshotFfi(
            records = previous.records.map { existing ->
                if (GroupIds.peerID(existing.group.groupId) == conversationID) updatedCore else existing
            },
            departedEpochs = previous.departedEpochs
        )
        registry.wipe()
        registry.importSnapshot(nextCore)
        val nextSnapshot = registry.exportSnapshot().toAndroid()
        return if (commitSnapshot(nextSnapshot, previous)) {
            nextSnapshot.records[conversationID]
        } else {
            null
        }
    }

    internal fun remove(conversationID: String, throughEpoch: Long): Boolean {
        if (!isReady) return false
        val groupID = GroupIds.groupID(conversationID) ?: return false
        val previous = registry.exportSnapshot()
        registry.removeGroup(groupID, throughEpoch.coerceAtLeast(0L).toUInt())
        return commitSnapshot(registry.exportSnapshot().toAndroid(), previous)
    }

    /**
     * Records that [member] proved they own [nostrPubkeyHex]. Returns false if nothing changed,
     * or if another member already proved ownership of the same key.
     */
    internal fun recordVerifiedRoute(
        conversationID: String,
        member: GroupMember,
        nostrPubkeyHex: String
    ): Boolean {
        if (!isReady) return false
        val current = record(conversationID) ?: return false
        val normalizedPubkey = nostrPubkeyHex.trim().lowercase()
        val existingRoute = VerifiedRoute(member.signingKey.toHexKey(), normalizedPubkey)
        if (current.verifiedRoutes[member.fingerprint] == existingRoute) return false
        val groupID = GroupIds.groupID(conversationID) ?: return false
        val previous = registry.exportSnapshot()
        val accepted = registry.recordVerifiedMemberNostrPubkey(
            groupId = groupID,
            memberFingerprint = member.fingerprint,
            signingKey = member.signingKey,
            nostrPubkeyHex = normalizedPubkey
        )
        if (!accepted) return false
        return commitSnapshot(registry.exportSnapshot().toAndroid(), previous)
    }

    /** Erases everything, whether or not the store could ever be opened. */
    fun wipe(): Boolean {
        registry.wipe()
        publish(GroupSnapshot())
        val wiped = vault.wipe()
        isReady = true
        return wiped
    }

    private fun <T> mutateRegistry(block: () -> T?): T? {
        val previous = registry.exportSnapshot()
        val result = block() ?: return null
        val nextSnapshot = registry.exportSnapshot().toAndroid()
        return if (commitSnapshot(nextSnapshot, previous)) result else null
    }

    private fun commitSnapshot(next: GroupSnapshot, rollback: GroupRegistrySnapshotFfi): Boolean {
        if (!isReady || !vault.save(GroupStorageCoding.encodeGroups(next))) {
            registry.wipe()
            registry.importSnapshot(rollback)
            return false
        }
        publish(next)
        return true
    }

    private fun publish(next: GroupSnapshot) {
        snapshot = next
        // Before the groups, so that a new group is never listed without its time.
        _groupAddedAtMs.value = next.records.mapValues { it.value.addedAtMs }
        _groups.value = next.records.values.map { it.group }
        _unseenGroupIDs.value = next.records.filterValues { it.isUnseen }.keys
    }

    private fun newKey() = GroupKey(randomBytes(BitchatGroup.KEY_LENGTH))

    private fun randomBytes(size: Int) = ByteArray(size).also(random::nextBytes)
}

private fun PendingState.toCoreKind(): PendingKeyDeliveryKind = when (this) {
    PendingState.INVITE -> PendingKeyDeliveryKind.INVITE
    PendingState.KEY_UPDATE -> PendingKeyDeliveryKind.KEY_UPDATE
}

private fun PendingKeyDeliveryKind.toAndroidState(): PendingState = when (this) {
    PendingKeyDeliveryKind.INVITE -> PendingState.INVITE
    PendingKeyDeliveryKind.KEY_UPDATE -> PendingState.KEY_UPDATE
}

private fun GroupRecord.toCore(): GroupRegistryRecordFfi = GroupRegistryRecordFfi(
    group = group.toCore(),
    key = key.bytes,
    isUnsolicited = isUnsolicited,
    isUnseen = isUnseen,
    pending = pending.map { (fp, state) ->
        PendingKeyDeliveryEntry(
            fingerprint = fp,
            kind = state.toCoreKind(),
            epoch = group.epoch.toUInt()
        )
    },
    verifiedRoutes = verifiedRoutes.mapNotNull { (fp, route) ->
        hexToKeyBytes(route.signingKeyHex)?.let { signingBytes ->
            VerifiedMemberNostrBindingEntry(
                fingerprint = fp,
                signingKey = signingBytes,
                nostrPubkeyHex = route.nostrPubkeyHex
            )
        }
    },
    addedAtMs = addedAtMs
)

private fun GroupRegistryRecordFfi.toAndroid(): GroupRecord = GroupRecord(
    group = BitchatGroup.fromCore(group),
    key = GroupKey(key),
    isUnsolicited = isUnsolicited,
    isUnseen = isUnseen,
    pending = pending.associate { it.fingerprint to it.kind.toAndroidState() },
    verifiedRoutes = verifiedRoutes.associate {
        it.fingerprint to VerifiedRoute(it.signingKey.toHexKey(), it.nostrPubkeyHex)
    },
    addedAtMs = addedAtMs
)

private fun GroupSnapshot.toCore(): GroupRegistrySnapshotFfi = GroupRegistrySnapshotFfi(
    records = records.values.map { it.toCore() },
    departedEpochs = departedEpochs.mapNotNull { (conversationID, epoch) ->
        GroupIds.groupID(conversationID)?.let { gid ->
            DepartedGroupEpoch(groupId = gid, throughEpoch = epoch.coerceAtLeast(0L).toUInt())
        }
    }
)

private fun GroupRegistrySnapshotFfi.toAndroid(): GroupSnapshot = GroupSnapshot(
    records = records.associate { rec ->
        val androidRec = rec.toAndroid()
        androidRec.group.peerID to androidRec
    },
    departedEpochs = departedEpochs.associate { dep ->
        GroupIds.peerID(dep.groupId) to dep.throughEpoch.toLong()
    }
)

private fun hexToKeyBytes(hex: String): ByteArray? {
    val clean = hex.trim()
    if (clean.length != 64) return null
    val out = ByteArray(32)
    for (i in 0 until 32) {
        val hi = Character.digit(clean[2 * i], 16)
        val lo = Character.digit(clean[2 * i + 1], 16)
        if (hi < 0 || lo < 0) return null
        out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
}
