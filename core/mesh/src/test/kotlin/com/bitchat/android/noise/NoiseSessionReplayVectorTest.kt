package com.bitchat.android.noise

import android.os.Build
import com.bitchat.core.cryptoGenerateX25519Keypair
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.P], manifest = Config.NONE)
class NoiseSessionReplayVectorTest {
    private val plaintext = "synthetic".toByteArray(Charsets.UTF_8)

    @Test
    fun `literal transport vectors decrypt once across byte and bit shifts`() = withEstablishedReceiver { receiver, frames ->
        val nonces = listOf(0, 1, 7, 8, 93, 99, 100)
        nonces.forEach { assertArrayEquals(plaintext, receiver.decrypt(frames[it])) }
        nonces.forEach { assertRejected(receiver, frames[it]) }
    }

    @Test
    fun `reordered unseen transport vectors remain eligible exactly once`() = withEstablishedReceiver { receiver, frames ->
        listOf(100, 93, 99).forEach { nonce ->
            assertArrayEquals(plaintext, receiver.decrypt(frames[nonce]))
            assertRejected(receiver, frames[nonce])
        }
    }

    @Test
    fun `window keeps the oldest seen bit and rejects the first expired nonce`() = withEstablishedReceiver { receiver, frames ->
        assertArrayEquals(plaintext, receiver.decrypt(frames[0]))
        assertArrayEquals(plaintext, receiver.decrypt(frames[1023]))
        assertRejected(receiver, frames[0])
        assertArrayEquals(plaintext, receiver.decrypt(frames[1024]))
        assertRejected(receiver, frames[0])
        assertArrayEquals(plaintext, receiver.decrypt(frames[1]))
    }

    @Test
    fun `unseen old transport frames obey the window boundary`() = withEstablishedReceiver { receiver, frames ->
        assertArrayEquals(plaintext, receiver.decrypt(frames[1024]))
        assertRejected(receiver, frames[0])
        assertArrayEquals(plaintext, receiver.decrypt(frames[1]))
        assertRejected(receiver, frames[1])
    }

    @Test
    fun `an unauthenticated high nonce cannot expire unseen transport frames`() = withEstablishedReceiver { receiver, frames ->
        val tampered = frames[1024].copyOf().apply { this[lastIndex] = (last().toInt() xor 1).toByte() }
        assertRejected(receiver, tampered)
        assertArrayEquals(plaintext, receiver.decrypt(frames[0]))
        assertArrayEquals(plaintext, receiver.decrypt(frames[1024]))
        assertRejected(receiver, frames[1024])
    }

    @Test
    fun `authentication failure does not consume a transport nonce`() = withEstablishedReceiver { receiver, frames ->
        val tampered = frames[100].copyOf().apply { this[lastIndex] = (last().toInt() xor 1).toByte() }
        assertRejected(receiver, tampered)
        assertArrayEquals(plaintext, receiver.decrypt(frames[100]))
        assertRejected(receiver, frames[100])
    }

    private fun assertRejected(session: NoiseSession, frame: ByteArray) {
        assertThrows(SessionError.DecryptionFailed::class.java) { session.decrypt(frame) }
    }

    private fun withEstablishedReceiver(block: (NoiseSession, List<ByteArray>) -> Unit) {
        val kpA = cryptoGenerateX25519Keypair()
        val kpB = cryptoGenerateX25519Keypair()
        val peerA = NoisePeerIdentity.derivePeerID(kpA.publicKey)!!
        val peerB = NoisePeerIdentity.derivePeerID(kpB.publicKey)!!
        val sender = NoiseSession(peerB, true, kpA.privateKey, kpA.publicKey, clock = { 0L })
        val receiver = NoiseSession(peerA, false, kpB.privateKey, kpB.publicKey, clock = { 0L })
        try {
            val m1 = sender.startHandshake()
            val m2 = receiver.processHandshakeMessage(m1)!!
            val m3 = sender.processHandshakeMessage(m2)!!
            assertNull(receiver.processHandshakeMessage(m3))
            assertTrue(sender.isEstablished() && receiver.isEstablished())
            val frames = List(1025) { sender.encrypt(plaintext) }
            block(receiver, frames)
        } finally {
            sender.destroy()
            receiver.destroy()
        }
    }
}
