package com.bitchat.android.services.meshgraph

import android.util.Log
import com.bitchat.android.protocol.BitchatPacket

/**
 * Computes shortest paths and v2 source-route plans on the current mesh graph via shared Rust
 * `bitchat-core` (`MeshTopologyGraph` deterministic BFS over confirmed bidirectional edges).
 */
object RoutePlanner {
    private const val TAG = "RoutePlanner"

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
     * Plan intermediate v2 source-route hops for [packet] enforcing all `SOURCE_ROUTING.md` §8
     * gates (v2-capable hops & destination, `<= 4` intermediate hops, 60 s topology TTL, and
     * 30 s route-failure cooldown).
     */
    fun planSourceRouteForPacket(
        packet: BitchatPacket,
        localPeerID: String,
        directlyConnectedPeers: List<String>
    ): List<ByteArray>? {
        val hops = MeshGraphService.getInstance().planSourceRouteForPacket(
            packet = packet,
            localPeerID = localPeerID,
            directlyConnectedPeers = directlyConnectedPeers
        )
        if (hops != null) {
            Log.d(TAG, "Planned v2 source route with ${hops.size} intermediate hop(s)")
        }
        return hops
    }
}
