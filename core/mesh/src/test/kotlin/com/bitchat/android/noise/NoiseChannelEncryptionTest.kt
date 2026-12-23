package com.bitchat.android.noise

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
class NoiseChannelEncryptionTest {

    @Test
    fun `encrypt decrypt commitment and key packet interop with JVM PBKDF2 AES-256-GCM`() {
        val enc = NoiseChannelEncryption()
        enc.setChannelPassword("", "#secret")
        assertFalse(enc.hasChannelKey("#secret"))

        enc.setChannelPassword("hunter2", "#secret")
        assertTrue(enc.hasChannelKey("#secret"))
        assertEquals("hunter2", enc.getChannelPassword("#secret"))
        assertEquals(setOf("#secret"), enc.getActiveChannels())

        // Cross-check Rust PBKDF2-HMAC-SHA256 + AES-256-GCM wire compatibility with JVM JCA
        val ciphertext = enc.encryptChannelMessage("hello mesh channel", "#secret")
        assertEquals("hello mesh channel", enc.decryptChannelMessage(ciphertext, "#secret"))

        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val spec = PBEKeySpec("hunter2".toCharArray(), "#secret".toByteArray(Charsets.UTF_8), 100_000, 256)
        val jvmKey = SecretKeySpec(factory.generateSecret(spec).encoded, "AES")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, jvmKey, GCMParameterSpec(128, ciphertext.sliceArray(0..11)))
        val jvmPlaintext = String(cipher.doFinal(ciphertext.sliceArray(12 until ciphertext.size)), Charsets.UTF_8)
        assertEquals("hello mesh channel", jvmPlaintext)

        val commitment = enc.calculateKeyCommitment("#secret")
        assertNotNull(commitment)
        assertTrue(enc.verifyKeyCommitment("#secret", commitment!!.uppercase()))
        assertFalse(enc.verifyKeyCommitment("#secret", "0".repeat(64)))

        val packet = enc.createChannelKeyPacket("hunter2", "#secret")
        assertNotNull(packet)
        assertEquals(Pair("#secret", "hunter2"), enc.processChannelKeyPacket(packet!!))
        assertNull(enc.processChannelKeyPacket("not-json".toByteArray()))

        assertThrows(IllegalArgumentException::class.java) {
            enc.decryptChannelMessage(ByteArray(10), "#secret")
        }
        assertThrows(IllegalStateException::class.java) {
            enc.encryptChannelMessage("hi", "#missing")
        }

        enc.clear()
        assertFalse(enc.hasChannelKey("#secret"))
        assertTrue(enc.getActiveChannels().isEmpty())
    }
}
