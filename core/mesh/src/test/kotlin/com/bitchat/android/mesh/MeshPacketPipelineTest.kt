package com.bitchat.android.mesh

import com.bitchat.android.protocol.BinaryProtocol
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.services.meshgraph.MeshGraphService
import com.bitchat.android.services.meshgraph.RoutePlanner
import com.bitchat.android.sync.GCSFilter
import com.bitchat.android.diagnostics.DebugSettingsManager
import com.bitchat.android.util.dataFromHexString
import com.bitchat.android.util.hexNibbleOrNegative
import com.bitchat.android.util.toHexString
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MeshPacketPipelineTest {

    @Test
    fun `hex encoding and decoding preserve round-trip and caller invalid-input rules`() {
        val bytes = ByteArray(256) { it.toByte() }
        val hex = bytes.toHexString()
        assertEquals(512, hex.length)
        assertEquals("00010203", bytes.toHexString(4))
        assertArrayEquals(bytes, hex.dataFromHexString())
        assertArrayEquals(bytes, "  0x${hex.uppercase()}  ".dataFromHexString())
        assertArrayEquals(byteArrayOf(0x01, 0x02), "\u20030102\u2003".dataFromHexString())
        assertNull("\u00000102".dataFromHexString())
        assertNull("0102\u0000".dataFromHexString())
        assertNull("abc".dataFromHexString())
        assertNull("zz".dataFromHexString())
        assertEquals(-1, hexNibbleOrNegative('z'))
        assertEquals(15, hexNibbleOrNegative('F'))
        assertArrayEquals(
            byteArrayOf(0x01, 0x23, 0x45, 0x67, 0x89.toByte(), 0xab.toByte(), 0xcd.toByte(), 0xef.toByte()),
            MeshPacketUtils.hexStringToByteArray("0123456789abcdef")
        )
    }

    @Test
    fun `compression entropy check matches threshold behavior via bitchat-core encoder`() {
        fun isCompressedOnWire(payload: ByteArray): Boolean {
            val encoded = BinaryProtocol.encode(
                BitchatPacket(
                    version = 1u,
                    type = MessageType.MESSAGE.value,
                    senderID = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8),
                    timestamp = 1_700_000_000_000uL,
                    payload = payload,
                    ttl = 5u
                ),
                padding = false
            )!!
            return (encoded[11].toUByte() and BinaryProtocol.Flags.IS_COMPRESSED) != 0u.toUByte()
        }

        // Too small (< 100 bytes)
        assertFalse(isCompressedOnWire(ByteArray(50) { 0x41 }))
        // Highly repetitive -> should compress
        assertTrue(isCompressedOnWire(ByteArray(500) { (it % 10).toByte() }))
        // All 256 unique bytes -> high entropy -> should not compress
        assertFalse(isCompressedOnWire(ByteArray(512) { (it and 0xFF).toByte() }))
    }

    @Test
    fun `BinaryProtocol encode round-trips v1 and v2 routed packets`() {
        val sender = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val recipient = byteArrayOf(9, 10, 11, 12, 13, 14, 15, 16)
        val hop = byteArrayOf(21, 22, 23, 24, 25, 26, 27, 28)
        val sig = ByteArray(64) { (it * 3).toByte() }
        val payload = "hello mesh optimization test ".repeat(10).toByteArray()

        val v1 = BitchatPacket(
            version = 1u,
            type = MessageType.MESSAGE.value,
            senderID = sender,
            recipientID = recipient,
            timestamp = 1_700_000_000_000uL,
            payload = payload,
            signature = sig,
            ttl = 7u
        )
        assertEquals(v1, BinaryProtocol.decode(BinaryProtocol.encode(v1, padding = true)!!))
        assertEquals(v1, BinaryProtocol.decode(BinaryProtocol.encode(v1, padding = false)!!))

        val v2 = BitchatPacket(
            version = 2u,
            type = MessageType.MESSAGE.value,
            senderID = sender,
            recipientID = recipient,
            timestamp = 1_700_000_000_000uL,
            payload = payload,
            signature = sig,
            ttl = 7u,
            route = listOf(hop)
        )
        val encodedPadded = BinaryProtocol.encode(v2, padding = true)
        assertNotNull(encodedPadded)
        val decoded = BinaryProtocol.decode(encodedPadded!!)
        assertNotNull(decoded)
        assertEquals(v2, decoded)

        val encodedUnpadded = BinaryProtocol.encode(v2, padding = false)
        assertNotNull(encodedUnpadded)
        assertEquals(v2, BinaryProtocol.decode(encodedUnpadded!!))

        val rsr = v1.copy(ttl = 0u, isRsr = true)
        val decodedRsr = BinaryProtocol.decode(BinaryProtocol.encode(rsr, padding = false)!!)
        assertNotNull(decodedRsr)
        assertTrue(decodedRsr!!.isRsr)
        assertEquals(rsr, decodedRsr)
    }

    @Test
    fun `BinaryProtocol padded v2 encode matches literal golden wire vector`() {
        val packet = BitchatPacket(
            version = 2u,
            type = MessageType.MESSAGE.value, // 0x02
            senderID = byteArrayOf(0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08),
            recipientID = null,
            timestamp = 0x0000018B_00000001uL,
            payload = byteArrayOf(0x41, 0x42, 0x43, 0x44), // "ABCD"
            signature = null,
            ttl = 5u
        )

        val encoded = BinaryProtocol.encode(packet, padding = true)
        assertNotNull(encoded)
        // Raw v2 size = 16 (header) + 8 (senderID) + 4 (payload) = 28 bytes.
        // MessagePadding.optimalBlockSize(28) pads to 256 bytes with 228 bytes of 0xE4 (PKCS#7).
        assertEquals(256, encoded!!.size)
        val expectedHeaderAndBody = byteArrayOf(
            // version=2, type=0x02, ttl=5
            0x02, 0x02, 0x05,
            // timestamp big-endian 0x0000018B00000001
            0x00, 0x00, 0x01, 0x8B.toByte(), 0x00, 0x00, 0x00, 0x01,
            // flags=0x00 (no recipient, no signature, uncompressed, no route)
            0x00,
            // v2 4-byte payload length = 4
            0x00, 0x00, 0x00, 0x04,
            // senderID
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            // payload "ABCD"
            0x41, 0x42, 0x43, 0x44
        )
        val expectedFull = ByteArray(256) { idx ->
            if (idx < expectedHeaderAndBody.size) expectedHeaderAndBody[idx] else 228.toByte()
        }
        assertArrayEquals(expectedFull, encoded)
        assertEquals(packet, BinaryProtocol.decode(encoded))
    }

    @Test
    fun `PeerManager startup cleanup does not crash under immediately executing dispatcher`() {
        val peerManager = PeerManager(cleanupDispatcher = Dispatchers.Unconfined)
        try {
            assertEquals(0, peerManager.getActivePeerCount())
            peerManager.updatePeerLastSeen("0102030405060708")
        } finally {
            peerManager.shutdown()
        }
    }

    @Test
    fun `FragmentManager reassembly preserves payload bytes`() {
        val manager = FragmentManager()
        try {
            val largePayload = ByteArray(2500) { (it * 31).toByte() }
            val original = BitchatPacket(
                version = 1u,
                type = MessageType.FILE_TRANSFER.value,
                senderID = MeshPacketUtils.hexStringToByteArray("0102030405060708"),
                timestamp = 1_700_000_000_000uL,
                payload = largePayload,
                ttl = 5u
            )
            val fragments = manager.createFragments(original)
            assertTrue("expected multiple fragments", fragments.size > 1)
            var reassembled: BitchatPacket? = null
            for (frag in fragments) {
                reassembled = manager.handleFragment(frag)
            }
            assertNotNull(reassembled)
            assertArrayEquals(largePayload, reassembled!!.payload)
            assertEquals(0u.toUByte(), reassembled.ttl)
        } finally {
            manager.shutdown()
        }
    }

    @Test
    fun `GCSFilter precomputed hashes produce identical membership results`() {
        val ids = List(200) { idx ->
            ByteArray(16) { b -> ((idx * 17 + b) and 0xFF).toByte() }
        }
        val params = GCSFilter.buildFilter(ids, maxBytes = 128, targetFpr = 0.01)
        assertTrue(params.data.size <= 128)
        val sorted = GCSFilter.decodeToSortedSet(params.p, params.m, params.data)
        val encodedCount = (params.m ushr params.p).toInt().coerceAtMost(ids.size)
        for (i in 0 until encodedCount) {
            val v = GCSFilter.h64(ids[i]) % params.m
            val nonZero = if (v == 0L) 1L else v
            assertTrue("encoded id $i must be present", GCSFilter.contains(sorted, nonZero))
        }
    }

    @Test
    fun `MeshGraphService skips snapshot rebuild on unchanged announces and RoutePlanner BFS finds shortest path`() {
        MeshGraphService.resetForTesting()
        val graph = MeshGraphService.getInstance()
        graph.updateFromAnnouncement("a", "Alice", listOf("b"), 100uL)
        graph.updateFromAnnouncement("b", "Bob", listOf("a", "c"), 100uL)
        graph.updateFromAnnouncement("c", "Carol", listOf("b"), 100uL)

        val snapshotBefore = graph.graphState.value
        // Newer timestamp, identical nickname and neighbors -> should keep the exact same snapshot instance
        graph.updateFromAnnouncement("b", "Bob", listOf("a", "c"), 200uL)
        assertTrue(snapshotBefore === graph.graphState.value)

        val path = RoutePlanner.shortestPath("a", "c")
        assertEquals(listOf("a", "b", "c"), path)
        MeshGraphService.resetForTesting()
    }

    @Test
    fun `MeshGraphService enforces v2 capability gating, 60s TTL, and 60s route-failure cooldown`() {
        MeshGraphService.resetForTesting()
        try {
            var nowMs = 10_000L
            val graph = MeshGraphService.getInstance()
            graph.clockMs = { nowMs }

            val local = "0101010101010101"
            val relay = "0202020202020202"
            val dest = "0303030303030303"

            graph.updateLocalNeighbors(local, "Local", listOf(relay))
            // Relay and dest initially announce without capabilities TLV (v1-only).
            graph.updateFromAnnouncement(relay, "Relay", listOf(local, dest), 100uL, hasCapabilitiesTlv = false)
            graph.updateFromAnnouncement(dest, "Dest", listOf(relay), 100uL, hasCapabilitiesTlv = false)

            val packet = BitchatPacket(
                version = 1u,
                type = MessageType.MESSAGE.value,
                senderID = MeshPacketUtils.hexStringToByteArray(local),
                recipientID = MeshPacketUtils.hexStringToByteArray(dest),
                timestamp = 10_000uL,
                payload = byteArrayOf(1, 2, 3),
                ttl = 5u
            )

            // Confirmed path exists, but v2 capability gate rejects v1-only relay/dest.
            assertEquals(listOf(local, relay, dest), RoutePlanner.shortestPath(local, dest))
            assertNull(RoutePlanner.planSourceRouteForPacket(packet, local, listOf(relay)))

            // Marking relay via capabilities TLV and dest via v2 packet unlocks source routing.
            graph.updateFromAnnouncement(relay, "Relay", listOf(local, dest), 200uL, hasCapabilitiesTlv = true)
            graph.markV2Capable(dest)
            assertTrue(graph.isV2Capable(relay))
            assertTrue(graph.isV2Capable(dest))

            val planned = RoutePlanner.planSourceRouteForPacket(packet, local, listOf(relay))
            assertNotNull(planned)
            assertEquals(1, planned!!.size)
            assertArrayEquals(MeshPacketUtils.hexStringToByteArray(relay), planned[0])

            // Direct connection gate and raw FRAGMENT gate must suppress source routing.
            assertNull(RoutePlanner.planSourceRouteForPacket(packet, local, listOf(relay, dest)))
            val fragment = packet.copy(type = MessageType.FRAGMENT.value)
            assertNull(RoutePlanner.planSourceRouteForPacket(fragment, local, listOf(relay)))

            // 60s route-failure cooldown temporarily suppresses source routing, then recovers.
            graph.recordRouteFailure(local, dest)
            assertTrue(graph.hasRecentRouteFailure(local, dest))
            assertNull(RoutePlanner.planSourceRouteForPacket(packet, local, listOf(relay)))

            nowMs += 30_000L
            assertTrue(graph.hasRecentRouteFailure(local, dest))
            assertNull(RoutePlanner.planSourceRouteForPacket(packet, local, listOf(relay)))

            // Refresh topology claims before crossing the 60s route-failure cooldown boundary.
            graph.updateLocalNeighbors(local, "Local", listOf(relay))
            graph.updateFromAnnouncement(relay, "Relay", listOf(local, dest), 300uL, hasCapabilitiesTlv = true)
            graph.updateFromAnnouncement(dest, "Dest", listOf(relay), 300uL, hasCapabilitiesTlv = true)

            nowMs += 30_000L
            assertFalse(graph.hasRecentRouteFailure(local, dest))
            assertNotNull(RoutePlanner.planSourceRouteForPacket(packet, local, listOf(relay)))

            // Past 60s default topology TTL, claims expire and source route planning returns null.
            nowMs += 31_000L
            assertNull(RoutePlanner.shortestPath(local, dest))
            assertNull(RoutePlanner.planSourceRouteForPacket(packet, local, listOf(relay)))
        } finally {
            MeshGraphService.resetForTesting()
        }
    }

    @Test
    fun `DebugSettingsManager records atomic totals and rolling 1m and 15m rates while sheet is hidden`() {
        val dbg = DebugSettingsManager.getInstance()
        dbg.setDebugSheetVisible(false)
        val beforeFlowCount = dbg.relayStats.value.totalIncomingCount
        val beforeOutgoingFlowCount = dbg.relayStats.value.totalOutgoingCount
        val pkt = BitchatPacket(
            version = 1u,
            type = MessageType.MESSAGE.value,
            senderID = MeshPacketUtils.hexStringToByteArray("1122334455667788"),
            timestamp = 1_700_000_000_000uL,
            payload = byteArrayOf(1, 2, 3),
            ttl = 7u
        )
        repeat(5) {
            dbg.logIncoming(pkt, "1122334455667788", "peer", "AA:BB:CC:DD:EE:FF", "0102030405060708")
        }
        repeat(3) {
            dbg.logOutgoing("MESSAGE", "1122334455667788", "peer", "AA:BB:CC:DD:EE:FF")
        }
        // UI StateFlow was not churned while hidden
        assertEquals(beforeFlowCount, dbg.relayStats.value.totalIncomingCount)
        assertEquals(beforeOutgoingFlowCount, dbg.relayStats.value.totalOutgoingCount)

        // Opening debug sheet snapshots both cumulative totals and rolling 1m/15m rates immediately
        dbg.setDebugSheetVisible(true)
        val opened = dbg.relayStats.value
        assertTrue(opened.totalIncomingCount >= beforeFlowCount + 5)
        assertTrue(opened.lastMinuteIncoming >= 5)
        assertTrue(opened.last15MinuteIncoming >= 5)
        assertTrue(opened.totalOutgoingCount >= beforeOutgoingFlowCount + 3)
        assertTrue(opened.lastMinuteOutgoing >= 3)
        assertTrue(opened.last15MinuteOutgoing >= 3)
        dbg.setDebugSheetVisible(false)
    }
}
