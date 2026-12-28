package com.bitchat.android.mesh

import com.bitchat.android.board.BoardStore
import com.bitchat.android.board.BoardWire
import com.bitchat.android.model.FragmentPayload
import com.bitchat.android.protocol.BinaryProtocol
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.core.protocolBroadcastMaxAgeMs
import com.bitchat.core.protocolBroadcastPacketExpiresAtMs
import com.bitchat.core.protocolIsBroadcastPacket
import com.bitchat.core.protocolIsFreshBroadcastPacket

/**
 * Shared freshness policy for public broadcast packets across ingress, relay, and gossip sync,
 * backed by `bitchat-core`.
 *
 * Matches iOS retention windows:
 * - Broadcast MESSAGE and GROUP_MESSAGE: 6 hours old, up to 2 minutes future skew.
 * - Broadcast FRAGMENT and FILE_TRANSFER: 15 minutes old, up to 2 minutes future skew.
 * - Broadcast FRAGMENT of a BOARD_POST: as old as a notice can get. Fragments carry the time the
 *   notice was posted, also when it is replayed days later. The notice itself is checked by
 *   [BoardStore] once it is complete.
 */
object BroadcastPacketPolicy {
    const val PUBLIC_MESSAGE_MAX_AGE_MS: Long = 6 * 60 * 60 * 1000L // 6 hours
    const val SHORT_PACKET_MAX_AGE_MS: Long = 15 * 60 * 1000L       // 15 minutes
    const val PUBLIC_PACKET_FUTURE_SKEW_MS: Long = 2 * 60 * 1000L   // 2 minutes
    private const val BOARD_FRAGMENT_MAX_AGE_MS: Long = BoardWire.MAX_LIFETIME_MS + BoardStore.CLOCK_SKEW_MS

    fun isBroadcast(packet: BitchatPacket): Boolean =
        protocolIsBroadcastPacket(BinaryProtocol.toCorePacket(packet))

    fun maxAgeMs(type: MessageType): Long? =
        protocolBroadcastMaxAgeMs(type.value)?.toLong()

    fun isBoardFragment(packet: BitchatPacket): Boolean =
        packet.type == MessageType.FRAGMENT.value &&
            FragmentPayload.decode(packet.payload)?.originalType == MessageType.BOARD_POST.value

    /**
     * Returns true when [packet] is within the allowed broadcast freshness window (or is not a
     * broadcast packet subject to broadcast age bounds).
     */
    fun isFreshBroadcast(packet: BitchatPacket, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (isBoardFragment(packet)) {
            if (!isBroadcast(packet)) return true
            if (packet.timestamp > Long.MAX_VALUE.toULong()) return false
            val ts = packet.timestamp.toLong()
            return ts <= nowMs + PUBLIC_PACKET_FUTURE_SKEW_MS && ts >= nowMs - BOARD_FRAGMENT_MAX_AGE_MS
        }
        return protocolIsFreshBroadcastPacket(
            BinaryProtocol.toCorePacket(packet),
            nowMs.coerceAtLeast(0L).toULong()
        )
    }

    fun expiresAtMs(packet: BitchatPacket): Long? {
        if (isBoardFragment(packet)) {
            if (packet.timestamp > Long.MAX_VALUE.toULong()) return null
            val ts = packet.timestamp.toLong()
            return if (ts > Long.MAX_VALUE - BOARD_FRAGMENT_MAX_AGE_MS) {
                Long.MAX_VALUE
            } else {
                ts + BOARD_FRAGMENT_MAX_AGE_MS
            }
        }
        return protocolBroadcastPacketExpiresAtMs(BinaryProtocol.toCorePacket(packet))?.toLong()
    }
}
