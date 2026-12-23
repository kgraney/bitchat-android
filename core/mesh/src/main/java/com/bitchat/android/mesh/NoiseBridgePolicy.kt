package com.bitchat.android.mesh

import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.util.toHexString
import com.bitchat.core.protocolShouldDropBridgedLocalNoisePacket

/**
 * Isolates per-transport Noise sessions across local transports bridged via
 * [com.bitchat.android.service.TransportBridgeService], backed by shared Rust `bitchat-core`.
 *
 * Each local transport (such as BLE and Wi-Fi Aware) owns its own NoiseSessionManager while
 * sharing the same local peer ID. Forwarding a locally originated NOISE_HANDSHAKE or
 * NOISE_ENCRYPTED packet onto another local transport that is directly connected to the recipient
 * delivers frames encrypted or initiated under one NoiseSessionManager into the peer's other
 * NoiseSessionManager, causing decrypt failures and conflicting handshakes. Third-party relayed
 * packets (senderID != localPeerID) continue to bridge normally so multi-hop mixed-transport
 * meshes keep working.
 */
object NoiseBridgePolicy {
    fun shouldDropBridgedLocalNoisePacket(
        packet: BitchatPacket,
        localPeerID: String,
        isDirectRecipient: (String) -> Boolean
    ): Boolean {
        val localPeerBytes = decodeLowercaseHexOrNull(localPeerID) ?: return false
        if (!protocolShouldDropBridgedLocalNoisePacket(
                packetType = packet.type,
                senderId = packet.senderID,
                recipientId = packet.recipientID,
                localPeerId = localPeerBytes,
                isDirectRecipient = true
            )
        ) {
            return false
        }
        val recipientID = packet.recipientID?.toHexString() ?: return false
        return protocolShouldDropBridgedLocalNoisePacket(
            packetType = packet.type,
            senderId = packet.senderID,
            recipientId = packet.recipientID,
            localPeerId = localPeerBytes,
            isDirectRecipient = isDirectRecipient(recipientID)
        )
    }

    private fun decodeLowercaseHexOrNull(hex: String): ByteArray? {
        if (hex.isEmpty() || hex.length % 2 != 0) return null
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = hexNibble(hex[i * 2])
            val lo = hexNibble(hex[i * 2 + 1])
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    private fun hexNibble(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        else -> -1
    }
}
