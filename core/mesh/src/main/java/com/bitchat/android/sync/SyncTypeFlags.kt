package com.bitchat.android.sync

import com.bitchat.android.protocol.MessageType
import com.bitchat.core.protocolIsGossipSyncableType
import com.bitchat.core.syncTypeFlagsContainsType
import com.bitchat.core.syncTypeFlagsDecode
import com.bitchat.core.syncTypeFlagsEncode
import com.bitchat.core.syncTypeFlagsFragmentsAndFiles
import com.bitchat.core.syncTypeFlagsFromMessageTypes
import com.bitchat.core.syncTypeFlagsFromRaw
import com.bitchat.core.syncTypeFlagsPublicMessages

/**
 * Packet types covered by one REQUEST_SYNC filter.
 *
 * Wire encoding, bit-index mapping, and unknown-bit masking are delegated to `bitchat-core`
 * so iOS and Android share identical little-endian bitfields.
 */
class SyncTypeFlags private constructor(val rawValue: Long) {
    fun contains(type: MessageType): Boolean =
        syncTypeFlagsContainsType(rawValue.toULong(), type.value)

    fun union(other: SyncTypeFlags): SyncTypeFlags =
        fromRawValue(rawValue or other.rawValue)

    fun encoded(): ByteArray? =
        syncTypeFlagsEncode(rawValue.toULong())

    override fun equals(other: Any?): Boolean =
        other is SyncTypeFlags && rawValue == other.rawValue

    override fun hashCode(): Int = rawValue.hashCode()

    companion object {
        val ANNOUNCE = of(MessageType.ANNOUNCE)
        val MESSAGE = of(MessageType.MESSAGE)
        val FRAGMENT = of(MessageType.FRAGMENT)
        val FILE_TRANSFER = of(MessageType.FILE_TRANSFER)
        val PUBLIC_MESSAGES = SyncTypeFlags(syncTypeFlagsPublicMessages().toLong())
        val FRAGMENTS_AND_FILES = SyncTypeFlags(syncTypeFlagsFragmentsAndFiles().toLong())
        val GROUP_MESSAGE = of(MessageType.GROUP_MESSAGE)
        val BOARD = of(MessageType.BOARD_POST)

        fun of(vararg types: MessageType): SyncTypeFlags =
            SyncTypeFlags(
                syncTypeFlagsFromMessageTypes(ByteArray(types.size) { types[it].value.toByte() }).toLong()
            )

        fun decode(data: ByteArray): SyncTypeFlags? =
            syncTypeFlagsDecode(data)?.let { SyncTypeFlags(it.toLong()) }

        internal fun fromRawValue(rawValue: Long): SyncTypeFlags =
            SyncTypeFlags(syncTypeFlagsFromRaw(rawValue.toULong()).toLong())

        /**
         * Returns true only for public broadcast packet types that may be fragmented and replayed
         * through gossip sync. Ephemeral types (`NOSTR_CARRIER`, `VOICE_FRAME`), nested fragments,
         * local control frames, and directed Noise frames are rejected fail-closed. Fragments of a
         * `BOARD_POST` are left out too: a sync of notices serves them whole.
         */
        fun isSyncableFragmentOriginalType(type: MessageType): Boolean =
            type != MessageType.BOARD_POST && protocolIsGossipSyncableType(type.value)

        fun isSyncableFragmentOriginalType(rawType: UByte): Boolean =
            MessageType.fromValue(rawType)?.let(::isSyncableFragmentOriginalType) ?: false
    }
}
