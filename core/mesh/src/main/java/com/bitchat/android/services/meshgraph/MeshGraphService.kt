package com.bitchat.android.services.meshgraph

import com.bitchat.android.protocol.BinaryProtocol
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.util.toHexString
import com.bitchat.core.MeshTopologyGraph
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Maintains an internal graph of the mesh based on gossip, backed by shared Rust
 * `bitchat-core` (`MeshTopologyGraph`, formally verified with TLA+/TLC and Kani).
 *
 * Uses `MeshTopologyGraph.withDefaults()` (60 s entry TTL, 60 s route-failure cooldown,
 * v2-capability tracking, and 4-hop source-route origination gates per `SOURCE_ROUTING.md` §8).
 */
class MeshGraphService private constructor() {
    data class GraphNode(val peerID: String, val nickname: String?)
    data class GraphEdge(val a: String, val b: String, val isConfirmed: Boolean, val confirmedBy: String? = null)
    data class GraphSnapshot(val nodes: List<GraphNode>, val edges: List<GraphEdge>)

    private val coreGraph = MeshTopologyGraph.withDefaults()

    // Injectable wall clock for deterministic TTL and failure-cooldown unit tests.
    internal var clockMs: () -> Long = { System.currentTimeMillis() }

    // Bidirectional mapping so both canonical 16-char lowercase hex peer IDs and synthetic test IDs
    // (e.g. "PeerA", "a") round-trip losslessly through the 8-byte Rust peer ID representation.
    private val stringToBytes = HashMap<String, ByteArray>()
    private val bytesToString = HashMap<String, String>()
    private var syntheticCounter = 1L

    private val _graphState = MutableStateFlow(GraphSnapshot(emptyList(), emptyList()))
    val graphState: StateFlow<GraphSnapshot> = _graphState.asStateFlow()

    /**
     * Update graph from a verified announcement via `bitchat-core`.
     * Replaces previous neighbors for origin if this is newer (by timestamp).
     */
    fun updateFromAnnouncement(
        originPeerID: String,
        originNickname: String?,
        neighborsOrNull: List<String>?,
        timestamp: ULong,
        hasCapabilitiesTlv: Boolean = false
    ) {
        synchronized(this) {
            val originBytes = internPeerId(originPeerID)
            // On Android, an omitted direct-neighbors TLV (`neighborsOrNull == null`) from a
            // newer announcement signals that the peer currently has zero direct neighbors;
            // pass an explicit empty list to `bitchat-core` (`Some(&[])`) so stale edges are
            // cleared, while `updateNickname` passes `null` (`None`) to preserve claims.
            val neighborBytes = neighborsOrNull?.map { internPeerId(it) } ?: emptyList()
            val changed = coreGraph.updateFromAnnouncement(
                origin = originBytes,
                nickname = originNickname,
                neighbors = neighborBytes,
                hasCapabilitiesTlv = hasCapabilitiesTlv,
                packetTimestampMs = timestamp,
                nowMs = nowMsU64()
            )
            if (changed) {
                publishSnapshot()
            }
        }
    }

    /** True when both peers' latest announcements list each other (a confirmed direct link). */
    fun isConfirmedNeighbor(a: String, b: String): Boolean = synchronized(this) {
        val aBytes = lookupPeerId(a) ?: return false
        val bBytes = lookupPeerId(b) ?: return false
        coreGraph.hasConfirmedEdge(aBytes, bBytes, nowMsU64())
    }

    /**
     * Update our local node's direct neighbor list using `MeshTopologyGraph.updateLocalNeighbors`,
     * protecting the local root from eviction under remote announcement floods and recording
     * local v2 capability.
     */
    fun updateLocalNeighbors(
        localPeerID: String,
        localNickname: String?,
        neighbors: List<String>
    ) {
        synchronized(this) {
            val now = nowMsU64()
            val localBytes = internPeerId(localPeerID)
            val neighborBytes = neighbors.map { internPeerId(it) }
            val nickChanged = if (localNickname != null) {
                coreGraph.updateFromAnnouncement(
                    origin = localBytes,
                    nickname = localNickname,
                    neighbors = null,
                    hasCapabilitiesTlv = true,
                    packetTimestampMs = now,
                    nowMs = now
                )
            } else {
                false
            }
            coreGraph.markV2Capable(localBytes, now)
            val neighborsChanged = coreGraph.updateLocalNeighbors(
                localPeerId = localBytes,
                neighbors = neighborBytes,
                nowMs = now
            )
            if (nickChanged || neighborsChanged) {
                publishSnapshot()
            }
        }
    }

    /** Record that [peerID] authenticated a v2 packet or capabilities TLV. */
    fun markV2Capable(peerID: String) {
        synchronized(this) {
            coreGraph.markV2Capable(internPeerId(peerID), nowMsU64())
        }
    }

    fun isV2Capable(peerID: String): Boolean = synchronized(this) {
        val bytes = lookupPeerId(peerID) ?: return false
        coreGraph.isV2Capable(bytes, nowMsU64())
    }

    /** Record a route failure so source-route origination backs off to flooding for 60 s. */
    fun recordRouteFailure(fromPeerID: String, toPeerID: String) {
        synchronized(this) {
            coreGraph.recordRouteFailure(
                fromPeer = internPeerId(fromPeerID),
                toPeer = internPeerId(toPeerID),
                nowMs = nowMsU64()
            )
        }
    }

    fun hasRecentRouteFailure(fromPeerID: String, toPeerID: String): Boolean = synchronized(this) {
        val fromBytes = lookupPeerId(fromPeerID) ?: return false
        val toBytes = lookupPeerId(toPeerID) ?: return false
        coreGraph.hasRecentRouteFailure(fromBytes, toBytes, nowMsU64())
    }

    fun updateNickname(peerID: String, nickname: String?) {
        if (nickname == null) return
        synchronized(this) {
            val originBytes = internPeerId(peerID)
            val changed = coreGraph.updateFromAnnouncement(
                origin = originBytes,
                nickname = nickname,
                neighbors = null,
                hasCapabilitiesTlv = false,
                packetTimestampMs = 0uL,
                nowMs = nowMsU64()
            )
            if (changed) {
                publishSnapshot()
            }
        }
    }

    /**
     * Remove a peer from the graph completely (e.g. when stale/offline).
     */
    fun removePeer(peerID: String) {
        synchronized(this) {
            val bytes = lookupPeerId(peerID)
            if (bytes != null) {
                coreGraph.removePeer(bytes)
            }
            publishSnapshot()
        }
    }

    /**
     * Compute shortest confirmed bidirectional path `[src, ..., dst]` via `bitchat-core`.
     */
    internal fun shortestPath(
        src: String,
        dst: String,
        requireV2Capable: Boolean = false
    ): List<String>? {
        if (src == dst) return listOf(src)
        synchronized(this) {
            val srcBytes = lookupPeerId(src) ?: return null
            val dstBytes = lookupPeerId(dst) ?: return null
            val now = nowMsU64()
            if (coreGraph.hasConfirmedEdge(srcBytes, dstBytes, now)) {
                return listOf(src, dst)
            }
            val intermediateHops = coreGraph.findSourceRoute(
                fromPeer = srcBytes,
                toPeer = dstBytes,
                maxIntermediateHops = MAX_SOURCE_ROUTE_INTERMEDIATE_HOPS,
                requireV2Capable = requireV2Capable,
                nowMs = now
            ) ?: return null
            val path = ArrayList<String>(intermediateHops.size + 2)
            path.add(src)
            for (hop in intermediateHops) {
                path.add(decodePeerId(hop))
            }
            path.add(dst)
            return path
        }
    }

    /**
     * Evaluate all source-route origination gates (Gates 0–6 of `SOURCE_ROUTING.md` §8) via
     * `bitchat-core`'s `MeshTopologyGraph.planSourceRouteForPacket`:
     * - locally authored, unicast, `ttl > 1`, not already routed, not raw `FRAGMENT`
     * - recipient not directly connected
     * - confirmed bidirectional path of `<= 4` intermediate hops where every intermediate hop
     *   and destination is verified v2-capable
     * - no recent 30 s route-failure cooldown
     */
    internal fun planSourceRouteForPacket(
        packet: BitchatPacket,
        localPeerID: String,
        directlyConnectedPeers: List<String>
    ): List<ByteArray>? = synchronized(this) {
        val localBytes = internPeerId(localPeerID)
        val directBytes = directlyConnectedPeers.map(::internPeerId)
        coreGraph.planSourceRouteForPacket(
            packet = BinaryProtocol.toCorePacket(packet),
            localPeerId = localBytes,
            directlyConnectedPeers = directBytes,
            nowMs = nowMsU64()
        )
    }

    private fun publishSnapshot() {
        val coreSnapshot = coreGraph.snapshot(nowMsU64())
        val nodeList = coreSnapshot.nodes
            .map { GraphNode(decodePeerId(it.peerId), it.nickname) }
            .sortedBy { it.peerID }
        val edgeList = coreSnapshot.edges
            .map { edge ->
                val aId = decodePeerId(edge.peerA)
                val bId = decodePeerId(edge.peerB)
                val (orderedA, orderedB) = if (aId <= bId) aId to bId else bId to aId
                GraphEdge(
                    a = orderedA,
                    b = orderedB,
                    isConfirmed = edge.isConfirmed,
                    confirmedBy = edge.confirmedBy?.let(::decodePeerId)
                )
            }
            .sortedWith(compareBy({ it.a }, { it.b }))
        _graphState.value = GraphSnapshot(nodeList, edgeList)
    }

    private fun internPeerId(peerID: String): ByteArray {
        stringToBytes[peerID]?.let { return it }
        // Real peer IDs convert both ways by themselves. Remembering every one that any
        // announcement lists would grow without limit.
        parseStrictHexPeerId(peerID)?.let { return it }
        val bytes = ByteArray(8).also { buf ->
            val id = syntheticCounter++
            buf[0] = 0xFE.toByte()
            for (i in 1 until 8) {
                buf[i] = ((id ushr (8 * (7 - i))) and 0xFFL).toByte()
            }
        }
        stringToBytes[peerID] = bytes
        bytesToString[bytes.toHexString()] = peerID
        return bytes
    }

    private fun lookupPeerId(peerID: String): ByteArray? =
        stringToBytes[peerID] ?: parseStrictHexPeerId(peerID)

    private fun decodePeerId(bytes: ByteArray): String {
        val hex = bytes.toHexString()
        return bytesToString[hex] ?: hex
    }

    private fun parseStrictHexPeerId(peerID: String): ByteArray? {
        if (peerID.length != 16) return null
        val out = ByteArray(8)
        for (i in 0 until 8) {
            val c1 = peerID[i * 2]
            val c2 = peerID[i * 2 + 1]
            if (c1 !in '0'..'9' && c1 !in 'a'..'f') return null
            if (c2 !in '0'..'9' && c2 !in 'a'..'f') return null
            val hi = Character.digit(c1, 16)
            val lo = Character.digit(c2, 16)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    private fun nowMsU64(): ULong = clockMs().coerceAtLeast(0L).toULong()

    companion object {
        private const val MAX_SOURCE_ROUTE_INTERMEDIATE_HOPS = 4u

        @Volatile private var INSTANCE: MeshGraphService? = null
        fun getInstance(): MeshGraphService = INSTANCE ?: synchronized(this) {
            INSTANCE ?: MeshGraphService().also { INSTANCE = it }
        }

        @org.jetbrains.annotations.TestOnly
        fun resetForTesting() {
            synchronized(this) {
                INSTANCE?.coreGraph?.close()
                INSTANCE = null
            }
        }
    }
}
