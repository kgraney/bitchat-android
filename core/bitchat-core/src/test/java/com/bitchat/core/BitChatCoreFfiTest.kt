package com.bitchat.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Smoke test verifying real JNA -> libbitchat_core.so FFI calls across Slices 1–5
 * inside Android's Gradle JVM unit test runner.
 */
class BitChatCoreFfiTest {

    @Test
    fun `ffi wire nostr noise and router smoke test`() {
        val version = coreVersion()
        assertTrue("coreVersion should not be empty", version.isNotEmpty())

        // Slice 1-2: Outer wire packet round-trip + limits
        val aliceId = ByteArray(8) { 0x01 }
        val bobId = ByteArray(8) { 0x02 }
        val payload = "hello from android gradle jvm".toByteArray(Charsets.UTF_8)
        val pkt = BitchatPacket(
            version = 2u,
            packetType = 0x11u,
            senderId = aliceId,
            recipientId = bobId,
            timestamp = 1_764_460_800_000uL,
            payload = payload,
            signature = null,
            ttl = 7u,
            route = null,
            isRsr = false,
            wirePayload = null
        )
        val encoded = encodePacket(pkt, true)
        val decoded = decodePacketWithLimits(encoded, androidCompatDecodeLimits())
        assertArrayEquals(payload, decoded.payload)
        assertEquals(7u.toUByte(), decoded.ttl)

        // Slice 3: Nostr NIP-17 round-trip
        val aliceNostr = nostrGenerateKeypair()
        val bobNostr = nostrGenerateKeypair()
        val wrap = nostrCreatePrivateMessage(
            content = "hello nostr android",
            recipientPubkeyHex = bobNostr.publicKeyHex,
            senderPrivateKeyHex = aliceNostr.privateKeyHex,
            format = EnvelopeFormat.NIP44_V2,
            nowUnixSecs = 1_764_460_800L
        )
        val dec = nostrDecryptPrivateMessage(wrap, bobNostr.privateKeyHex)
        assertEquals("hello nostr android", dec.content)
        assertEquals(aliceNostr.publicKeyHex, dec.senderPubkey)

        // Slice 4: Noise XX handshake + transport encryption with peer-ID binding
        val aNoise = cryptoGenerateX25519Keypair()
        val bNoise = cryptoGenerateX25519Keypair()
        val aPeerId = shortPeerIdBytes(aNoise.publicKey)
        val bPeerId = shortPeerIdBytes(bNoise.publicKey)
        val t0 = 1_764_460_800_000uL

        NoiseSession.newXx(NoiseRole.INITIATOR, aNoise.privateKey, bPeerId, t0).use { aSess ->
            NoiseSession.newXx(NoiseRole.RESPONDER, bNoise.privateKey, aPeerId, t0).use { bSess ->
                val m1 = aSess.startHandshake(t0)
                val m2 = bSess.processHandshakeMessage(m1, t0 + 1uL)!!
                val m3 = aSess.processHandshakeMessage(m2, t0 + 2uL)!!
                assertNull(bSess.processHandshakeMessage(m3, t0 + 3uL))
                assertTrue(aSess.isEstablished() && bSess.isEstablished())

                val ct = aSess.encrypt("secret".toByteArray(), t0 + 10uL)
                val pt = bSess.decrypt(ct, t0 + 11uL)
                assertEquals("secret", pt.decodeToString())
            }
        }

        // Slice 5: MessageRouter failover
        MessageRouter.withDefaults().use { router ->
            router.updatePeerReachability(
                peerKey = "bob",
                reachability = listOf(
                    PeerReachability(TransportKind.BLE_MESH, connected = true, reachable = true, prompt = true, secure = true),
                    PeerReachability(TransportKind.NOSTR, connected = false, reachable = true, prompt = true, secure = true)
                ),
                nowMs = t0
            )
            val initCmds = router.sendPrivate("bob", "and-1", "hi", t0)
            assertEquals(1, initCmds.size)
            assertEquals(TransportKind.BLE_MESH, (initCmds[0] as RouterCommand.SendViaTransport).transport)
            val failoverCmds = router.tick(t0 + 4_000uL)
            assertEquals(1, failoverCmds.size)
            assertEquals(TransportKind.NOSTR, (failoverCmds[0] as RouterCommand.SendViaTransport).transport)
        }
    }
}
