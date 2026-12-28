package com.bitchat.android.noise

import com.bitchat.core.cryptoGenerateX25519Keypair
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ReplayWindowTest {
    private fun withEstablishedPair(block: (NoiseSession, NoiseSession) -> Unit) {
        val kpA = cryptoGenerateX25519Keypair()
        val kpB = cryptoGenerateX25519Keypair()
        val peerA = NoisePeerIdentity.derivePeerID(kpA.publicKey)!!
        val peerB = NoisePeerIdentity.derivePeerID(kpB.publicKey)!!
        val initiator = NoiseSession(peerB, true, kpA.privateKey, kpA.publicKey, clock = { 0L })
        val responder = NoiseSession(peerA, false, kpB.privateKey, kpB.publicKey, clock = { 0L })
        try {
            val m1 = initiator.startHandshake()
            val m2 = responder.processHandshakeMessage(m1)!!
            val m3 = initiator.processHandshakeMessage(m2)!!
            assertNull(responder.processHandshakeMessage(m3))
            assertTrue(initiator.isEstablished() && responder.isEstablished())
            block(initiator, responder)
        } finally {
            initiator.destroy()
            responder.destroy()
        }
    }

    @Test
    fun `every nonce inside the window is rejected on replay`() = withEstablishedPair { sender, receiver ->
        val frames = List(101) { idx -> sender.encrypt("m-$idx".toByteArray()) }
        for (nonce in 0..100) {
            assertArrayEquals("m-$nonce".toByteArray(), receiver.decrypt(frames[nonce]))
        }
        for (nonce in 0..100) {
            assertThrows(SessionError.DecryptionFailed::class.java) {
                receiver.decrypt(frames[nonce])
            }
        }
    }

    @Test
    fun `a late unseen nonce inside the window is still accepted`() = withEstablishedPair { sender, receiver ->
        val frames = List(14) { idx -> sender.encrypt("m-$idx".toByteArray()) }
        for (nonce in listOf(0, 1, 2, 3, 4, 6, 7, 8, 9, 10, 5, 13, 11, 12)) {
            assertArrayEquals("m-$nonce".toByteArray(), receiver.decrypt(frames[nonce]))
            assertThrows(SessionError.DecryptionFailed::class.java) {
                receiver.decrypt(frames[nonce])
            }
        }
    }
}
