package com.bitchat.android.services.meshgraph

import android.util.Log
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.util.toHexString
import com.bitchat.core.BleTransportPolicyEngine
import com.google.gson.JsonObject
import com.google.gson.JsonParser

/**
 * Computes shortest paths and v2 source-route plans on the current mesh graph via shared Rust
 * `bitchat-core` (`MeshTopologyGraph` deterministic BFS over confirmed bidirectional edges plus
 * `BleTransportPolicyEngine` passive source-route black-hole suppression).
 */
object RoutePlanner {
    private const val TAG = "RoutePlanner"

    private val passiveRoutePolicy = BleTransportPolicyEngine()

    /**
     * Return full confirmed bidirectional path `[src, ..., dst]` if reachable, else null.
     */
    fun shortestPath(src: String, dst: String): List<String>? {
        val path = MeshGraphService.getInstance().shortestPath(src, dst)
        if (path != null) {
            Log.d(TAG, "Computed path $path")
        }
        return path
    }

    /**
     * Records inbound traffic from [peerID] so passive source-route black-hole suppression clears.
     */
    fun noteInboundActivity(peerID: String, nowMs: Long = System.currentTimeMillis()) {
        runCatching {
            val req = JsonObject().apply {
                addProperty("peer_id", peerID.lowercase())
                addProperty("now_ms", nowMs.coerceAtLeast(0L))
            }
            passiveRoutePolicy.commandJson("route_note_inbound", req.toString())
        }
    }

    internal fun isPassivelySuppressed(peerID: String, nowMs: Long): Boolean = runCatching {
        val req = JsonObject().apply {
            addProperty("peer_id", peerID.lowercase())
            addProperty("now_ms", nowMs.coerceAtLeast(0L))
        }
        JsonParser.parseString(
            passiveRoutePolicy.commandJson("route_is_suppressed", req.toString())
        ).asJsonObject.get("suppressed")?.asBoolean == true
    }.getOrDefault(false)

    internal fun noteRoutedSend(peerID: String, nowMs: Long) {
        runCatching {
            val req = JsonObject().apply {
                addProperty("peer_id", peerID.lowercase())
                addProperty("now_ms", nowMs.coerceAtLeast(0L))
            }
            passiveRoutePolicy.commandJson("route_note_send", req.toString())
        }
    }

    /**
     * Plan intermediate v2 source-route hops for [packet] enforcing all `SOURCE_ROUTING.md` §8
     * gates (v2-capable hops & destination, `<= 4` intermediate hops, 60 s topology TTL,
     * route-failure cooldown, and passive black-hole suppression).
     */
    fun planSourceRouteForPacket(
        packet: BitchatPacket,
        localPeerID: String,
        directlyConnectedPeers: List<String>
    ): List<ByteArray>? {
        val nowMs = System.currentTimeMillis()
        val recipientHex = packet.recipientID?.toHexString()?.lowercase()
        if (recipientHex != null && isPassivelySuppressed(recipientHex, nowMs)) {
            Log.d(TAG, "Suppressing v2 source route to ${recipientHex.take(8)} (passive failure cache)")
            return null
        }
        val hops = MeshGraphService.getInstance().planSourceRouteForPacket(
            packet = packet,
            localPeerID = localPeerID,
            directlyConnectedPeers = directlyConnectedPeers
        )
        if (!hops.isNullOrEmpty()) {
            if (recipientHex != null) {
                noteRoutedSend(recipientHex, nowMs)
            }
            Log.d(TAG, "Planned v2 source route with ${hops.size} intermediate hop(s)")
        }
        return hops
    }
}
