package com.bitchat.android.nostr

import com.bitchat.core.NostrException
import com.bitchat.core.nostrNip44ConversationKey
import com.bitchat.core.nostrNip44Decrypt
import com.bitchat.core.nostrNip44Encrypt
import com.bitchat.core.nostrNip44EncryptWithNonce
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class Nip44v2Test {

    // Official NIP-44 v2 conversation key vector from nip44.vectors.json
    @Test
    fun officialConversationKeyVector() {
        val sec1Hex = "0000000000000000000000000000000000000000000000000000000000000001"
        val sec2Hex = "0000000000000000000000000000000000000000000000000000000000000002"
        val pub1Hex = NostrCrypto.derivePublicKey(sec1Hex)
        val pub2Hex = NostrCrypto.derivePublicKey(sec2Hex)

        val conv12 = nostrNip44ConversationKey(sec1Hex.hexToByteArray(), pub2Hex.hexToByteArray())
        val conv21 = nostrNip44ConversationKey(sec2Hex.hexToByteArray(), pub1Hex.hexToByteArray())

        assertArrayEquals(conv12, conv21)
        assertEquals(
            "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d",
            conv12.toHexString()
        )
    }

    // Official NIP-44 v2 encrypt/decrypt vector from nip44.vectors.json (plaintext = "a")
    @Test
    fun officialEncryptDecryptVector() {
        val sec1Hex = "0000000000000000000000000000000000000000000000000000000000000001"
        val sec2Hex = "0000000000000000000000000000000000000000000000000000000000000002"
        val pub2Hex = NostrCrypto.derivePublicKey(sec2Hex)
        val convKey = nostrNip44ConversationKey(sec1Hex.hexToByteArray(), pub2Hex.hexToByteArray())
        val nonce =
            "0000000000000000000000000000000000000000000000000000000000000001".hexToByteArray()
        val expectedPayload =
            "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb"

        val encrypted = nostrNip44EncryptWithNonce(plaintext = "a", conversationKey = convKey, nonce = nonce)
        assertEquals(expectedPayload, encrypted)

        val decrypted = nostrNip44Decrypt(payload = expectedPayload, conversationKey = convKey)
        assertEquals("a", decrypted)
    }

    @Test
    fun multiBlockUtf8AndMaxPlaintextRoundTrip() {
        val alice = NostrIdentity.generate()
        val bob = NostrIdentity.generate()
        val convAlice = nostrNip44ConversationKey(
            alice.privateKeyHex.hexToByteArray(),
            bob.publicKeyHex.hexToByteArray()
        )
        val convBob = nostrNip44ConversationKey(
            bob.privateKeyHex.hexToByteArray(),
            alice.publicKeyHex.hexToByteArray()
        )
        assertArrayEquals(convAlice, convBob)

        val unicodeBody = "Hello NIP-44 v2! " + "\uD83C\uDF10".repeat(200) + " — naïve café 日本語"
        val encryptedUnicode = nostrNip44Encrypt(unicodeBody, convAlice)
        assertEquals(unicodeBody, nostrNip44Decrypt(encryptedUnicode, convBob))

        val maxPlaintextSize = 65_535
        val maxBase64Length = 87_472
        val maxBody = "x".repeat(maxPlaintextSize)
        val encryptedMax = nostrNip44Encrypt(maxBody, convAlice)
        assertEquals(maxBase64Length, encryptedMax.length)
        assertEquals(maxBody, nostrNip44Decrypt(encryptedMax, convBob))

        // Over max size fails closed
        assertThrows(NostrException.InvalidPlaintextLength::class.java) {
            nostrNip44Encrypt("x".repeat(maxPlaintextSize + 1), convAlice)
        }
        // Empty plaintext fails closed
        assertThrows(NostrException.InvalidPlaintextLength::class.java) {
            nostrNip44Encrypt("", convAlice)
        }
    }

    @Test
    fun decryptRejectsTamperedMacUnsupportedVersionAndHashPrefix() {
        val alice = NostrIdentity.generate()
        val bob = NostrIdentity.generate()
        val convKey = nostrNip44ConversationKey(
            alice.privateKeyHex.hexToByteArray(),
            bob.publicKeyHex.hexToByteArray()
        )
        val encrypted = nostrNip44Encrypt("hello nip44", convKey)
        val raw = Base64.getDecoder().decode(encrypted)

        // Tampered MAC
        val badMac = raw.copyOf()
        badMac[badMac.size - 1] = (badMac[badMac.size - 1].toInt() xor 0x01).toByte()
        assertThrows(NostrException.InvalidMac::class.java) {
            nostrNip44Decrypt(Base64.getEncoder().encodeToString(badMac), convKey)
        }

        // Unsupported version byte (0x00, 0x01, 0x03, 0xFF)
        for (badVer in listOf(0, 1, 3, 255)) {
            val badVersion = raw.copyOf()
            badVersion[0] = badVer.toByte()
            val ex = assertThrows(NostrException.UnsupportedNip44Version::class.java) {
                nostrNip44Decrypt(Base64.getEncoder().encodeToString(badVersion), convKey)
            }
            assertEquals(badVer, ex.version.toInt() and 0xFF)
        }

        // '#' prefix (NIP-44 future non-base64 extension marker)
        assertThrows(NostrException::class.java) {
            nostrNip44Decrypt("#" + encrypted.drop(1), convKey)
        }
    }

    @Test
    fun decryptRejectsNonZeroPaddingAndInvalidUtf8() {
        val alice = NostrIdentity.generate()
        val bob = NostrIdentity.generate()
        val convKey = nostrNip44ConversationKey(
            alice.privateKeyHex.hexToByteArray(),
            bob.publicKeyHex.hexToByteArray()
        )
        val nonce = ByteArray(32) { 0x42 }

        // Craft valid MAC over padded buffer with a non-zero trailing pad byte
        val badPadded = ByteArray(34)
        badPadded[0] = 0
        badPadded[1] = 1
        badPadded[2] = 'a'.code.toByte()
        badPadded[33] = 0x01 // non-zero trailing pad byte
        val badPadPayload = craftRawNip44Payload(convKey, nonce, badPadded)
        assertThrows(NostrException.InvalidPadding::class.java) {
            nostrNip44Decrypt(badPadPayload, convKey)
        }

        // Craft valid MAC over padded buffer containing invalid UTF-8 bytes (0xFF, 0xFE)
        val badUtf8Padded = ByteArray(34)
        badUtf8Padded[0] = 0
        badUtf8Padded[1] = 2
        badUtf8Padded[2] = 0xFF.toByte()
        badUtf8Padded[3] = 0xFE.toByte()
        val badUtf8Payload = craftRawNip44Payload(convKey, nonce, badUtf8Padded)
        assertThrows(NostrException.InvalidUtf8::class.java) {
            nostrNip44Decrypt(badUtf8Payload, convKey)
        }
    }

    @Test
    fun conversationKeyRejectsInvalidKeys() {
        val valid = NostrIdentity.generate()
        val zero32 = ByteArray(32)
        val allFf32 = ByteArray(32) { 0xFF.toByte() }
        val orderN = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141".hexToByteArray()
        val validPub = valid.publicKeyHex.hexToByteArray()
        val validPriv = valid.privateKeyHex.hexToByteArray()

        assertThrows(NostrException.InvalidPrivateKey::class.java) {
            nostrNip44ConversationKey(zero32, validPub)
        }
        assertThrows(NostrException.InvalidPrivateKey::class.java) {
            nostrNip44ConversationKey(orderN, validPub)
        }
        assertThrows(NostrException.InvalidPrivateKey::class.java) {
            nostrNip44ConversationKey(allFf32, validPub)
        }
        assertThrows(NostrException.InvalidPublicKey::class.java) {
            nostrNip44ConversationKey(validPriv, allFf32)
        }
        assertThrows(NostrException::class.java) {
            nostrNip44ConversationKey(ByteArray(31), validPub)
        }
        assertThrows(NostrException::class.java) {
            nostrNip44ConversationKey(validPriv, ByteArray(33))
        }
    }

    private fun craftRawNip44Payload(
        convKey: ByteArray,
        nonce: ByteArray,
        paddedPlaintext: ByteArray
    ): String {
        require(paddedPlaintext.size == 34)
        // Encrypt a known 1-byte plaintext with the same (convKey, nonce) to recover the
        // exact NIP-44 ChaCha20 keystream without relying on JCA ChaCha20 provider quirks
        // (e.g. Conscrypt registered by Robolectric in the same test worker JVM).
        val basePayload = Base64.getDecoder().decode(nostrNip44EncryptWithNonce("a", convKey, nonce))
        val baseCt = basePayload.copyOfRange(33, 33 + 34)
        val knownPadded = ByteArray(34).apply {
            this[0] = 0
            this[1] = 1
            this[2] = 'a'.code.toByte()
        }
        val ct = ByteArray(34) { i ->
            (baseCt[i].toInt() xor knownPadded[i].toInt() xor paddedPlaintext[i].toInt()).toByte()
        }

        val okm = hkdfExpandSha256(convKey, nonce, 76)
        val hmacKey = okm.copyOfRange(44, 76)
        val mac = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(hmacKey, "HmacSHA256"))
            update(nonce)
            update(ct)
            doFinal()
        }

        val payload = ByteArray(1 + 32 + ct.size + 32)
        payload[0] = 2
        System.arraycopy(nonce, 0, payload, 1, 32)
        System.arraycopy(ct, 0, payload, 33, ct.size)
        System.arraycopy(mac, 0, payload, 33 + ct.size, 32)
        return Base64.getEncoder().encodeToString(payload)
    }

    private fun hkdfExpandSha256(prk: ByteArray, info: ByteArray, outputLength: Int): ByteArray {
        val hashLen = 32
        val n = (outputLength + hashLen - 1) / hashLen
        val okm = ByteArray(n * hashLen)
        var previous = ByteArray(0)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        for (counter in 1..n) {
            mac.reset()
            mac.update(previous)
            mac.update(info)
            mac.update(counter.toByte())
            previous = mac.doFinal()
            System.arraycopy(previous, 0, okm, (counter - 1) * hashLen, hashLen)
        }
        return okm.copyOf(outputLength)
    }
}
