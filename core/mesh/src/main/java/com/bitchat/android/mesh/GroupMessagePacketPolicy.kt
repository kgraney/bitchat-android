package com.bitchat.android.mesh

import com.bitchat.android.protocol.BinaryProtocol
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.protocol.SpecialRecipients
import com.bitchat.core.protocolBroadcastPacketExpiresAtMs
import com.bitchat.core.protocolGroupMessageHasEnvelopeShape
import com.bitchat.core.protocolGroupMessageIsAcceptable
import com.bitchat.core.protocolGroupMessageIsSilentTelemetry
import com.bitchat.core.protocolIsFreshBroadcastPacket

/**
 * Checks an opaque private-group packet before it is stored, relayed or delivered,
 * backed by shared Rust `bitchat-core`.
 *
 * The outer packet is unsigned and anyone can send one, so only well-formed, broadcast and recent
 * packets may reach the gossip store. Lives in the mesh package because relays without private
 * groups, such as Wear, enforce it too.
 */
object GroupMessagePacketPolicy {
    /** Same as iOS `TransportConfig.bleMaxTimestampSkewMs`. */
    const val MAX_FUTURE_SKEW_MS = 120_000L
    /** Same as the age limit in iOS `handleGroupMessage`. */
    const val MAX_AGE_MS = 6 * 60 * 60 * 1_000L

    fun isAcceptable(packet: BitchatPacket, nowMs: Long): Boolean =
        protocolGroupMessageIsAcceptable(
            BinaryProtocol.toCorePacket(packet),
            nowMs.coerceAtLeast(0L).toULong()
        )

    fun isFresh(packet: BitchatPacket, nowMs: Long): Boolean {
        if (packet.timestamp > Long.MAX_VALUE.toULong() || nowMs < 0L) return false
        val core = BinaryProtocol.toCorePacket(
            packet.copy(
                type = MessageType.GROUP_MESSAGE.value,
                recipientID = SpecialRecipients.BROADCAST
            )
        )
        return protocolIsFreshBroadcastPacket(core, nowMs.toULong())
    }

    /** Wall-clock time after which [packet] is no longer fresh. */
    fun expiresAtMs(packet: BitchatPacket): Long {
        val core = BinaryProtocol.toCorePacket(
            packet.copy(
                type = MessageType.GROUP_MESSAGE.value,
                recipientID = SpecialRecipients.BROADCAST
            )
        )
        return protocolBroadcastPacketExpiresAtMs(core)?.toLong()
            ?: (packet.timestamp.toLong() + MAX_AGE_MS)
    }

    /** The cleartext framing of `GroupMessageEnvelope`, without decrypting anything. */
    fun hasEnvelopeShape(payload: ByteArray): Boolean =
        protocolGroupMessageHasEnvelopeShape(payload)

    /**
     * Whether [payload] is a Crew Mode silent-telemetry envelope (`0x05 = 0x01`).
     * Silent pins are ephemeral and must not be cached in the 6-hour gossip store.
     */
    fun isSilentTelemetry(payload: ByteArray): Boolean =
        protocolGroupMessageIsSilentTelemetry(payload)
}
