package com.bitchat.android.mesh

import android.util.Log
import com.bitchat.android.model.RoutedPacket
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.protocol.SpecialRecipients
import com.bitchat.android.util.toHexString
import com.bitchat.core.BitchatPacket as CoreBitchatPacket
import com.bitchat.core.RelayDecision
import com.bitchat.core.RelayEngine
import kotlinx.coroutines.*
import kotlin.random.Random

/**
 * Centralized packet relay management backed by shared Rust `bitchat-core` (`RelayEngine`).
 *
 * Handles TTL decrement, VoiceFrame TTL clamping, v2 source-route loop protection & unicast
 * forwarding with flood fallback, adaptive flood probability, and packet deduplication.
 */
class PacketRelayManager(private val myPeerID: String) {
    companion object {
        private const val TAG = "PacketRelayManager"
    }

    private val relayEngine = RelayEngine(hexStringToPeerBytes(myPeerID))

    private fun isRelayEnabled(): Boolean = try {
        com.bitchat.android.diagnostics.DebugSettingsManager.getInstance().packetRelayEnabled.value
    } catch (_: Exception) { true }

    // Delegate for callbacks
    var delegate: PacketRelayManagerDelegate? = null

    // Coroutines
    private val relayScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    /**
     * Main entry point for relay decisions.
     * Only packets that aren't specifically addressed to us should be passed here.
     */
    suspend fun handlePacketRelay(routed: RoutedPacket) {
        val packet = routed.packet
        val peerID = routed.peerID ?: "unknown"

        Log.d(TAG, "Evaluating relay for packet type ${packet.type} from $peerID (TTL: ${packet.ttl})")

        // Double-check this packet isn't addressed to us (honoring delegate broadcast recipient).
        if (isPacketAddressedToMe(packet)) {
            Log.d(TAG, "Packet addressed to us, skipping relay")
            return
        }

        // Skip our own packets
        if (peerID == myPeerID) {
            Log.d(TAG, "Packet from ourselves, skipping relay")
            return
        }

        // Check TTL upfront before querying network size
        if (packet.ttl == 0u.toUByte()) {
            Log.d(TAG, "TTL expired, not relaying packet")
            return
        }

        val messageType = MessageType.fromValue(packet.type)
        val relayEnabled = isRelayEnabled()

        // Public live video (0x2D, not yet modeled in bitchat-core RelayEngine) is conservatively
        // capped at 2 hops total (direct neighbors + 1 relay hop) even if a remote peer originates
        // with a higher TTL, preventing multi-hop flood amplification. Jitter runs off the caller's
        // per-peer worker so sleeping never stalls live streams.
        if (messageType == MessageType.VIDEO_FRAME) {
            if (packet.isRsr || !relayEnabled) return
            val networkSize = delegate?.getNetworkSize() ?: 1
            val relayPacket = packet.copy(ttl = 0u.toUByte())
            relayScope.launch {
                delay(Random.nextLong(8L, 26L))
                forwardVideoFrame(routed, relayPacket, peerID, networkSize)
            }
            return
        }

        val networkSize = delegate?.getNetworkSize() ?: 1
        relayEngine.setRelayEnabled(relayEnabled)

        val broadcastRecipient = delegate?.getBroadcastRecipient()
        val normalizedRecipient = packet.recipientID?.let { rec ->
            if (broadcastRecipient != null && rec.contentEquals(broadcastRecipient)) {
                SpecialRecipients.BROADCAST
            } else {
                rec
            }
        }
        val effectiveVersion = if (!packet.route.isNullOrEmpty() && packet.version < 2u.toUByte()) {
            2u.toUByte()
        } else {
            packet.version
        }
        val corePacket = CoreBitchatPacket(
            version = effectiveVersion,
            packetType = packet.type,
            senderId = packet.senderID,
            recipientId = normalizedRecipient,
            timestamp = packet.timestamp,
            payload = packet.payload,
            signature = packet.signature,
            ttl = packet.ttl,
            route = packet.route,
            isRsr = packet.isRsr,
            wirePayload = null
        )

        val decision = relayEngine.evaluateRelay(
            packet = corePacket,
            networkSize = networkSize.coerceAtLeast(0).toUInt(),
            nowMs = System.currentTimeMillis().coerceAtLeast(0L).toULong(),
            randomUnit = Random.nextDouble()
        )

        val isVoiceFrame = messageType == MessageType.VOICE_FRAME
        when (decision) {
            is RelayDecision.Drop -> {
                Log.d(TAG, "Relay decision: DROP (${decision.reason}) for packet type ${packet.type}")
            }

            is RelayDecision.ForwardUnicast -> {
                val relayPacket = packet.copy(ttl = decision.packet.ttl)
                val nextHopIdHex = decision.nextHop.toHexString()
                val execute = {
                    val success = try {
                        delegate?.sendToPeer(nextHopIdHex, RoutedPacket(relayPacket, peerID, routed.relayAddress))
                    } catch (_: Exception) {
                        false
                    } ?: false
                    if (success) {
                        Log.i(TAG, "📦 Source-route relay: ${peerID.take(8)} -> ${nextHopIdHex.take(8)} (type ${packet.type}, TTL ${relayPacket.ttl})")
                    } else {
                        recordRouteFailure(nextHopIdHex, packet)
                        if (decision.fallbackFlood && relayEnabled) {
                            Log.w(TAG, "Source-route next hop ${nextHopIdHex.take(8)} not directly connected; falling back to broadcast")
                            relayPacket(RoutedPacket(relayPacket, peerID, routed.relayAddress))
                        }
                    }
                }
                if (isVoiceFrame) {
                    relayScope.launch {
                        delay(Random.nextLong(8L, 26L))
                        execute()
                    }
                } else {
                    execute()
                }
            }

            is RelayDecision.Flood -> {
                val relayPacket = packet.copy(ttl = decision.packet.ttl)
                if (isVoiceFrame) {
                    relayScope.launch {
                        delay(Random.nextLong(8L, 26L))
                        relayPacket(RoutedPacket(relayPacket, peerID, routed.relayAddress))
                    }
                } else {
                    relayPacket(RoutedPacket(relayPacket, peerID, routed.relayAddress))
                }
            }
        }
    }

    private fun forwardVideoFrame(
        routed: RoutedPacket,
        relayPacket: BitchatPacket,
        peerID: String,
        networkSize: Int
    ) {
        val packet = routed.packet
        val route = relayPacket.route
        if (!route.isNullOrEmpty()) {
            if (route.map { it.toHexString() }.toSet().size < route.size) {
                Log.w(TAG, "Packet with duplicate hops dropped")
                return
            }
            val myIdBytes = hexStringToPeerBytes(myPeerID)
            val index = route.indexOfFirst { it.contentEquals(myIdBytes) }
            if (index >= 0) {
                val nextHopIdHex: String? = run {
                    val nextIndex = index + 1
                    if (nextIndex < route.size) {
                        route[nextIndex].toHexString()
                    } else {
                        relayPacket.recipientID?.toHexString()
                    }
                }
                if (nextHopIdHex != null) {
                    val success = try {
                        delegate?.sendToPeer(nextHopIdHex, RoutedPacket(relayPacket, peerID, routed.relayAddress))
                    } catch (_: Exception) {
                        false
                    } ?: false
                    if (success) {
                        Log.i(TAG, "📦 Source-route relay: ${peerID.take(8)} -> ${nextHopIdHex.take(8)} (type ${packet.type}, TTL ${relayPacket.ttl})")
                        return
                    } else {
                        recordRouteFailure(nextHopIdHex, packet)
                        Log.w(TAG, "Source-route next hop ${nextHopIdHex.take(8)} not directly connected; falling back to broadcast")
                    }
                }
            }
        }

        if (shouldRelayVideoFrame(networkSize)) {
            relayPacket(RoutedPacket(relayPacket, peerID, routed.relayAddress))
        }
    }

    private fun recordRouteFailure(nextHopIdHex: String, packet: BitchatPacket) {
        try {
            val graph = com.bitchat.android.services.meshgraph.MeshGraphService.getInstance()
            graph.recordRouteFailure(myPeerID, nextHopIdHex)
            packet.recipientID?.let { rec ->
                if (!rec.contentEquals(SpecialRecipients.BROADCAST)) {
                    val recHex = rec.toHexString()
                    graph.recordRouteFailure(myPeerID, recHex)
                    graph.recordRouteFailure(packet.senderID.toHexString(), recHex)
                }
            }
        } catch (_: Exception) { }
    }

    /**
     * Check if a packet is specifically addressed to us
     */
    internal fun isPacketAddressedToMe(packet: BitchatPacket): Boolean {
        val recipientID = packet.recipientID

        // No recipient means broadcast (not addressed to us specifically)
        if (recipientID == null) {
            return false
        }

        // Check if it's a broadcast recipient
        val broadcastRecipient = delegate?.getBroadcastRecipient()
        if (broadcastRecipient != null && recipientID.contentEquals(broadcastRecipient)) {
            return false
        }

        // Check if recipient matches our peer ID
        val recipientIDString = recipientID.toHexString()
        return recipientIDString == myPeerID
    }
    /**
     * Adaptive relay probability for high-rate live video frames based on network size.
     */
    private fun shouldRelayVideoFrame(networkSize: Int): Boolean {
        val relayProb = when {
            networkSize <= 10 -> 1.0    // Always relay in small networks
            networkSize <= 30 -> 0.85   // High probability for medium networks
            networkSize <= 50 -> 0.7    // Moderate probability
            networkSize <= 100 -> 0.55  // Lower probability for large networks
            else -> 0.4                 // Lowest probability for very large networks
        }
        return Random.nextDouble() < relayProb
    }
    /**
     * Actually broadcast the packet for relay
     */
    private fun relayPacket(routed: RoutedPacket) {
        Log.d(TAG, "🔄 Relaying packet type ${routed.packet.type} with TTL ${routed.packet.ttl}")
        delegate?.broadcastPacket(routed)
    }

    /**
     * Get debug information
     */
    fun getDebugInfo(): String {
        return buildString {
            appendLine("=== Packet Relay Manager Debug Info ===")
            appendLine("Relay Scope Active: ${relayScope.isActive}")
            appendLine("My Peer ID: $myPeerID")
            appendLine("Network Size: ${delegate?.getNetworkSize() ?: "unknown"}")
            appendLine("Dedup Cache Entries: ${relayEngine.dedupLen()}")
        }
    }

    /**
     * Shutdown the relay manager
     */
    fun shutdown() {
        Log.d(TAG, "Shutting down PacketRelayManager")
        relayScope.cancel()
        relayEngine.close()
    }
}

/**
 * Delegate interface for packet relay manager callbacks
 */
interface PacketRelayManagerDelegate {
    // Network information
    fun getNetworkSize(): Int
    fun getBroadcastRecipient(): ByteArray
    
    // Packet operations
    fun broadcastPacket(routed: RoutedPacket)
    fun sendToPeer(peerID: String, routed: RoutedPacket): Boolean
}

private fun hexStringToPeerBytes(hex: String): ByteArray {
    val result = ByteArray(8)
    var idx = 0
    var out = 0
    while (idx + 1 < hex.length && out < 8) {
        val b = hex.substring(idx, idx + 2).toIntOrNull(16)?.toByte() ?: 0
        result[out++] = b
        idx += 2
    }
    return result
}
