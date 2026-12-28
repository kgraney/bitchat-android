package com.bitchat.android.noise

import com.bitchat.core.cryptoGenerateX25519Keypair
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class NoiseTransportFrameVectorTest {

    @Test
    fun `NoiseSession transport frames carry 4-byte BE nonce and reject tampering or replay`() {
        val kpA = cryptoGenerateX25519Keypair()
        val kpB = cryptoGenerateX25519Keypair()
        val peerIdA = NoisePeerIdentity.derivePeerID(kpA.publicKey)!!
        val peerIdB = NoisePeerIdentity.derivePeerID(kpB.publicKey)!!
        val initiator = NoiseSession(peerIdB, isInitiator = true, localStaticPrivateKey = kpA.privateKey, localStaticPublicKey = kpA.publicKey, clock = { 0L })
        val responder = NoiseSession(peerIdA, isInitiator = false, localStaticPrivateKey = kpB.privateKey, localStaticPublicKey = kpB.publicKey, clock = { 0L })
        try {
            val m1 = initiator.startHandshake()
            val m2 = responder.processHandshakeMessage(m1)!!
            val m3 = initiator.processHandshakeMessage(m2)!!
            assertNull(responder.processHandshakeMessage(m3))
            assertTrue(initiator.isEstablished() && responder.isEstablished())

            val plaintext = "bitchat-noise-transport-vector".toByteArray(Charsets.UTF_8)
            val frame0 = initiator.encrypt(plaintext)
            val frame1 = initiator.encrypt(plaintext)

            // Wire format: BE32(nonce) || ciphertext || 16-byte Poly1305 tag
            assertEquals(4 + plaintext.size + 16, frame0.size)
            assertArrayEquals(byteArrayOf(0, 0, 0, 0), frame0.copyOf(4))
            assertArrayEquals(byteArrayOf(0, 0, 0, 1), frame1.copyOf(4))

            // Tampering nonce prefix, ciphertext, or Poly1305 tag must fail closed without consuming nonce
            for (bitOffset in listOf(3, 4, frame1.lastIndex)) {
                val tampered = frame1.copyOf()
                tampered[bitOffset] = (tampered[bitOffset].toInt() xor 0x01).toByte()
                assertThrows(SessionError.DecryptionFailed::class.java) {
                    responder.decrypt(tampered)
                }
            }

            assertArrayEquals(plaintext, responder.decrypt(frame0))
            assertArrayEquals(plaintext, responder.decrypt(frame1))
            assertThrows(SessionError.DecryptionFailed::class.java) {
                responder.decrypt(frame1)
            }
        } finally {
            initiator.destroy()
            responder.destroy()
        }
    }

    @Test
    fun `NoiseSession replay window rejects previously accepted nonces across window advances`() {
        val kpA = cryptoGenerateX25519Keypair()
        val kpB = cryptoGenerateX25519Keypair()
        val peerIdA = NoisePeerIdentity.derivePeerID(kpA.publicKey)!!
        val peerIdB = NoisePeerIdentity.derivePeerID(kpB.publicKey)!!
        val initiator = NoiseSession(peerIdB, isInitiator = true, localStaticPrivateKey = kpA.privateKey, localStaticPublicKey = kpA.publicKey, clock = { 0L })
        val responder = NoiseSession(peerIdA, isInitiator = false, localStaticPrivateKey = kpB.privateKey, localStaticPublicKey = kpB.publicKey, clock = { 0L })
        try {
            val m1 = initiator.startHandshake()
            val m2 = responder.processHandshakeMessage(m1)!!
            val m3 = initiator.processHandshakeMessage(m2)!!
            assertNull(responder.processHandshakeMessage(m3))
            assertTrue(initiator.isEstablished() && responder.isEstablished())

            val ciphertexts = List(10) { idx -> initiator.encrypt("msg-$idx".toByteArray()) }

            // Deliver 0, 1, 2 -> window shifts within byte 0
            assertEquals("msg-0", String(responder.decrypt(ciphertexts[0])))
            assertEquals("msg-1", String(responder.decrypt(ciphertexts[1])))
            assertEquals("msg-2", String(responder.decrypt(ciphertexts[2])))

            assertThrows(SessionError.DecryptionFailed::class.java) { responder.decrypt(ciphertexts[0]) }
            assertThrows(SessionError.DecryptionFailed::class.java) { responder.decrypt(ciphertexts[1]) }

            // Advance across byte boundary (nonce 9 -> offset 9 for nonce 0, offset 7 for nonce 2)
            assertEquals("msg-9", String(responder.decrypt(ciphertexts[9])))

            assertThrows(SessionError.DecryptionFailed::class.java) { responder.decrypt(ciphertexts[0]) }

            // Unseen out-of-order nonce 5 succeeds once and fails on replay
            assertEquals("msg-5", String(responder.decrypt(ciphertexts[5])))
            assertThrows(SessionError.DecryptionFailed::class.java) { responder.decrypt(ciphertexts[5]) }
        } finally {
            initiator.destroy()
            responder.destroy()
        }
    }
}
