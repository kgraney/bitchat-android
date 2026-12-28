package com.bitchat.android.sync

import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.util.toHexString
import com.bitchat.core.BitchatPacket as CoreBitchatPacket
import com.bitchat.core.computePacketId

/**
 * Deterministic packet ID helper for sync purposes backed by shared Rust `bitchat-core`.
 * Uses SHA-256 over `[type | senderID | timestamp | payload]` truncated to 16 bytes.
 */
object PacketIdUtil {
    fun computeIdBytes(packet: BitchatPacket): ByteArray = computePacketId(
        CoreBitchatPacket(
            version = packet.version,
            packetType = packet.type,
            senderId = packet.senderID,
            recipientId = packet.recipientID,
            timestamp = packet.timestamp,
            payload = packet.payload,
            signature = packet.signature,
            ttl = packet.ttl,
            route = packet.route,
            isRsr = false,
            wirePayload = null
        )
    )

    fun computeIdHex(packet: BitchatPacket): String {
        return computeIdBytes(packet).toHexString()
    }
}

