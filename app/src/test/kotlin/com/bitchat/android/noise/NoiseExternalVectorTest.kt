package com.bitchat.android.noise

import com.bitchat.core.CryptoException
import com.bitchat.core.cryptoGenerateX25519Keypair
import com.bitchat.core.cryptoNoiseOpenOneWayX
import com.bitchat.core.cryptoNoiseSealOneWayX
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * End-to-end verification of `bitchat-core`'s Noise_XX_25519_ChaChaPoly_SHA256 and
 * Noise_X_25519_ChaChaPoly_SHA256 state machines through the Android wrapper layer.
 */
class NoiseExternalVectorTest {

    @Test
    fun `Noise XX handshake derives matching channel binding and bidirectional transport keys`() {
        val kpA = cryptoGenerateX25519Keypair()
        val kpB = cryptoGenerateX25519Keypair()
        val peerA = NoisePeerIdentity.derivePeerID(kpA.publicKey)!!
        val peerB = NoisePeerIdentity.derivePeerID(kpB.publicKey)!!
        val initiator = NoiseSession(peerB, true, kpA.privateKey, kpA.publicKey, clock = { 0L })
        val responder = NoiseSession(peerA, false, kpB.privateKey, kpB.publicKey, clock = { 0L })
        try {
            val m1 = initiator.startHandshake()
            assertEquals(32, m1.size)
            val m2 = responder.processHandshakeMessage(m1)!!
            assertEquals(96, m2.size)
            val m3 = initiator.processHandshakeMessage(m2)!!
            assertEquals(64, m3.size)
            assertNull(responder.processHandshakeMessage(m3))

            assertTrue(initiator.isEstablished())
            assertTrue(responder.isEstablished())
            assertArrayEquals(initiator.getHandshakeHash(), responder.getHandshakeHash())
            assertArrayEquals(kpB.publicKey, initiator.getRemoteStaticPublicKey())
            assertArrayEquals(kpA.publicKey, responder.getRemoteStaticPublicKey())

            val msg1 = "Carl Menger".toByteArray()
            assertArrayEquals(msg1, initiator.decrypt(responder.encrypt(msg1)))
            val msg2 = "Jean-Baptiste Say".toByteArray()
            assertArrayEquals(msg2, responder.decrypt(initiator.encrypt(msg2)))
            val msg3 = "Eugen Böhm von Bawerk".toByteArray()
            assertArrayEquals(msg3, initiator.decrypt(responder.encrypt(msg3)))
        } finally {
            initiator.destroy()
            responder.destroy()
        }
    }

    @Test
    fun `Noise state machine rejects invalid actions and a tampered handshake tag`() {
        val kpA = cryptoGenerateX25519Keypair()
        val kpB = cryptoGenerateX25519Keypair()
        val peerA = NoisePeerIdentity.derivePeerID(kpA.publicKey)!!
        val peerB = NoisePeerIdentity.derivePeerID(kpB.publicKey)!!
        val initiator = NoiseSession(peerB, true, kpA.privateKey, kpA.publicKey, clock = { 0L })
        val responder = NoiseSession(peerA, false, kpB.privateKey, kpB.publicKey, clock = { 0L })
        try {
            assertThrows(IllegalStateException::class.java) { responder.startHandshake() }
            val m1 = initiator.startHandshake()
            assertThrows(IllegalStateException::class.java) { initiator.startHandshake() }

            val m2 = responder.processHandshakeMessage(m1)!!
            val tampered = m2.copyOf()
            tampered[tampered.lastIndex] = (tampered.last().toInt() xor 1).toByte()

            assertThrows(Exception::class.java) {
                initiator.processHandshakeMessage(tampered)
            }
            assertTrue(initiator.getState() is NoiseSession.NoiseSessionState.Failed)
        } finally {
            initiator.destroy()
            responder.destroy()
        }
    }

    @Test
    fun `Noise X one-way encryption authenticates sender and binds prologue`() {
        val sender = cryptoGenerateX25519Keypair()
        val recipient = cryptoGenerateX25519Keypair()
        val prologue = "header".toByteArray()
        val plaintext = "associated".toByteArray()

        val sealed = cryptoNoiseSealOneWayX(sender.privateKey, recipient.publicKey, prologue, plaintext)
        assertThrows(CryptoException::class.java) {
            cryptoNoiseOpenOneWayX(recipient.privateKey, "wrong".toByteArray(), sealed)
        }
        val opened = cryptoNoiseOpenOneWayX(recipient.privateKey, prologue, sealed)
        assertArrayEquals(plaintext, opened.plaintext)
        assertArrayEquals(sender.publicKey, opened.senderStaticPublicKey)
    }
}
