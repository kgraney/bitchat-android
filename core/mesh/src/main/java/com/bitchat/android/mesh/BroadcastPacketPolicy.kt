package com.bitchat.android.mesh

import com.bitchat.android.protocol.BinaryProtocol
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.core.protocolBroadcastMaxAgeMs
import com.bitchat.core.protocolBroadcastPacketExpiresAtMs
import com.bitchat.core.protocolIsBoardFragment
import com.bitchat.core.protocolIsBroadcastPacket
import com.bitchat.core.protocolIsFreshBroadcastPacket

/**
 * Shared freshness policy for public broadcast packets across ingress, relay, and gossip sync,
 * backed 100% by `bitchat-core`.
 *
 * Matches iOS retention windows:
 * - Broadcast MESSAGE and GROUP_MESSAGE: 6 hours old, up to 2 minutes future skew.
 * - Broadcast FRAGMENT and FILE_TRANSFER: 15 minutes old, up to 2 minutes future skew.
 * - Broadcast FRAGMENT of a BOARD_POST: 7 days + 1 hour clock skew (notices carry their
 *   original creation timestamp even when replayed days later during gossip sync).
 */
object BroadcastPacketPolicy {
    const val PUBLIC_MESSAGE_MAX_AGE_MS: Long = 6 * 60 * 60 * 1000L // 6 hours
    const val SHORT_PACKET_MAX_AGE_MS: Long = 15 * 60 * 1000L       // 15 minutes
    const val PUBLIC_PACKET_FUTURE_SKEW_MS: Long = 2 * 60 * 1000L   // 2 minutes

    fun isBroadcast(packet: BitchatPacket): Boolean =
        protocolIsBroadcastPacket(BinaryProtocol.toCorePacket(packet))

    fun maxAgeMs(type: MessageType): Long? =
        protocolBroadcastMaxAgeMs(type.value)?.toLong()

    fun isBoardFragment(packet: BitchatPacket): Boolean =
        protocolIsBoardFragment(BinaryProtocol.toCorePacket(packet))

    /**
     * Returns true when [packet] is within the allowed broadcast freshness window (or is not a
     * broadcast packet subject to broadcast age bounds).
     */
    fun isFreshBroadcast(packet: BitchatPacket, nowMs: Long = System.currentTimeMillis()): Boolean =
        protocolIsFreshBroadcastPacket(
            BinaryProtocol.toCorePacket(packet),
            nowMs.coerceAtLeast(0L).toULong()
        )

    fun expiresAtMs(packet: BitchatPacket): Long? =
        protocolBroadcastPacketExpiresAtMs(BinaryProtocol.toCorePacket(packet))?.toLong()
}
