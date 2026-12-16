package com.bitchat.android.favorites

import com.bitchat.android.crypto.NostrBindingProof
import com.bitchat.android.model.PrivateMessagePacket
import com.bitchat.android.nostr.Bech32
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FavoriteControlMessageTest {

    @Test
    fun `matches official BIP-340 Schnorr signing and verification test vectors`() {
        // BIP-340 vector 0 (even Y on P and R)
        val sk0 = "0000000000000000000000000000000000000000000000000000000000000003"
        val pk0 = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
        val msg0 = "0000000000000000000000000000000000000000000000000000000000000000"
        val aux0 = "0000000000000000000000000000000000000000000000000000000000000000"
        val expectedSig0 =
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215" +
                "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"

        assertEquals(pk0, NostrBindingProof.deriveXOnlyPublicKeyHex(sk0))
        val sig0 = NostrBindingProof.schnorrSign(msg0.hexToBytes(), sk0.hexToBytes(), aux0.hexToBytes())
        assertNotNull(sig0)
        assertEquals(expectedSig0, sig0!!.toHex())
        assertTrue(NostrBindingProof.schnorrVerify(msg0.hexToBytes(), sig0, pk0.hexToBytes()))

        // BIP-340 vector 1 (odd Y on P exercises scalar negation)
        val sk1 = "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef"
        val pk1 = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659"
        val msg1 = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89"
        val aux1 = "0000000000000000000000000000000000000000000000000000000000000001"
        val expectedSig1 =
            "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de3341" +
                "8906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a"

        assertEquals(pk1, NostrBindingProof.deriveXOnlyPublicKeyHex(sk1))
        val sig1 = NostrBindingProof.schnorrSign(msg1.hexToBytes(), sk1.hexToBytes(), aux1.hexToBytes())
        assertNotNull(sig1)
        assertEquals(expectedSig1, sig1!!.toHex())
        assertTrue(NostrBindingProof.schnorrVerify(msg1.hexToBytes(), sig1, pk1.hexToBytes()))

        // Negative BIP-340 verification checks: corrupted message, r >= p, s >= n
        val badMsg = msg0.hexToBytes().also { it[0] = 0x01 }
        assertFalse(NostrBindingProof.schnorrVerify(badMsg, sig0, pk0.hexToBytes()))
        val rOverflow = ByteArray(64) { 0xFF.toByte() }
        assertFalse(NostrBindingProof.schnorrVerify(msg0.hexToBytes(), rOverflow, pk0.hexToBytes()))
        val sOverflow = sig0.copyOf().also {
            for (i in 32 until 64) it[i] = 0xFF.toByte()
        }
        assertFalse(NostrBindingProof.schnorrVerify(msg0.hexToBytes(), sOverflow, pk0.hexToBytes()))
    }

    @Test
    fun `matches fixed golden vector for bitchat-invite-v1 signed favorite bundle`() {
        val seckey = "0000000000000000000000000000000000000000000000000000000000000003"
        val expectedNpub = "npub1lycg5qvjtrp3qjf5f7zl382j9x6nrjz9sdhenvyxq8c3808qxmus6gq266"
        val noiseKey = ByteArray(32) { (0x10 + it).toByte() }
        val signingKey = ByteArray(32) { (0x40 + it).toByte() }
        val auxRand = ByteArray(32) { 0xA5.toByte() }
        val expectedDigest = "354075140dbf11b4fd6b9ba190cc14db868623226387e88463f0b6809881f3e9"
        val expectedSignature =
            "64570be6eac0ae5a222f32409707ee71d2df9207df537d0166ae0b17d57b21c9" +
                "84d08fb8c428bbc853edbb42b71598bd35f2869a76ed7447bfc182539e591fb0"
        val expectedWire =
            "[FAVORITED]:npub1lycg5qvjtrp3qjf5f7zl382j9x6nrjz9sdhenvyxq8c3808qxmus6gq266" +
                ":EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8" +
                ":QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8" +
                ":ZFcL5urArloiLzJAlwfucdLfkgffU30BZq4LF9V7IcmE0I-4xCi7yFPtu0K3FZi9NfKGmnbtdEe_wYJTnlkfsA"

        assertEquals(expectedDigest, NostrBindingProof.bindingDigest(noiseKey, signingKey).toHex())
        val sig = NostrBindingProof.signBinding(noiseKey, signingKey, seckey, auxRand)
        assertNotNull(sig)
        assertEquals(expectedSignature, sig!!.toHex())

        val wire = NostrBindingProof.encodeSignedFavoritePayload(expectedNpub, noiseKey, signingKey, sig)
        assertEquals(expectedWire, wire)
        assertEquals(250, wire.toByteArray(Charsets.UTF_8).size)
        assertTrue(wire.toByteArray(Charsets.UTF_8).size <= 255)

        // Must round-trip cleanly inside PrivateMessagePacket's 255-byte TLV CONTENT limit.
        val pmBytes = PrivateMessagePacket(messageID = "golden-fav-1", content = wire).encode()
        assertNotNull("Signed 5-field [FAVORITED] must fit in PrivateMessagePacket TLV", pmBytes)
        val decodedPm = PrivateMessagePacket.decode(pmBytes!!)
        assertEquals(wire, decodedPm?.content)

        val parsed = FavoriteControlMessage.parse(wire)
        assertNotNull(parsed)
        assertTrue(parsed!!.isFavorite)
        assertEquals(expectedNpub, parsed.npub)
        assertTrue(parsed.hasValidBinding)
        assertFalse(parsed.hasInvalidBinding)
        assertArrayEquals(noiseKey, parsed.boundNoisePublicKey)
        assertArrayEquals(signingKey, parsed.boundSigningPublicKey)
        assertArrayEquals(sig, parsed.bindingSignature)
    }

    @Test
    fun `parses iOS 5-field signed favorite bundle and verifies Schnorr binding`() {
        val privHex = "0000000000000000000000000000000000000000000000000000000000000007"
        val pubHex = NostrBindingProof.deriveXOnlyPublicKeyHex(privHex)!!
        val npub = Bech32.encode("npub", pubHex.hexToBytes())
        val noiseKey = ByteArray(32) { (0x10 + it).toByte() }
        val signingKey = ByteArray(32) { (0x40 + it).toByte() }

        val encoded = FavoriteControlMessage.encodeSigned(
            isFavorite = true,
            npub = npub,
            noisePublicKey = noiseKey,
            signingPublicKey = signingKey,
            nostrPrivateKeyHex = privHex
        )

        assertEquals(5, encoded.split(":").size)
        assertTrue(encoded.toByteArray(Charsets.UTF_8).size <= 255)
        val parsed = FavoriteControlMessage.parse(encoded)
        assertNotNull(parsed)
        assertTrue(parsed!!.isFavorite)
        assertEquals(npub, parsed.npub)
        assertTrue(parsed.hasValidBinding)
        assertFalse(parsed.hasInvalidBinding)
        assertArrayEquals(noiseKey, parsed.boundNoisePublicKey)
        assertArrayEquals(signingKey, parsed.boundSigningPublicKey)
    }

    @Test
    fun `encodeSigned falls back to legacy 2-field if private key does not match npub`() {
        val privHexA = "0000000000000000000000000000000000000000000000000000000000000003"
        val privHexB = "0000000000000000000000000000000000000000000000000000000000000005"
        val npubA = Bech32.encode("npub", NostrBindingProof.deriveXOnlyPublicKeyHex(privHexA)!!.hexToBytes())
        val noiseKey = ByteArray(32) { 0x11 }
        val signingKey = ByteArray(32) { 0x22 }

        val encoded = FavoriteControlMessage.encodeSigned(
            isFavorite = true,
            npub = npubA,
            noisePublicKey = noiseKey,
            signingPublicKey = signingKey,
            nostrPrivateKeyHex = privHexB
        )

        assertEquals("[FAVORITED]:$npubA", encoded)
    }

    @Test
    fun `rejects tampered 5-field and malformed multi-field favorite bundles fail-closed`() {
        val privHex = "0000000000000000000000000000000000000000000000000000000000000009"
        val pubHex = NostrBindingProof.deriveXOnlyPublicKeyHex(privHex)!!
        val npub = Bech32.encode("npub", pubHex.hexToBytes())
        val noiseKey = ByteArray(32) { (0x20 + it).toByte() }
        val signingKey = ByteArray(32) { (0x50 + it).toByte() }

        val validSig = NostrBindingProof.signBinding(noiseKey, signingKey, privHex)!!
        val tamperedNoise = noiseKey.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        val forged = NostrBindingProof.encodeSignedFavoritePayload(npub, tamperedNoise, signingKey, validSig)

        val parsed = FavoriteControlMessage.parse(forged)
        assertNotNull(parsed)
        assertTrue(parsed!!.isFavorite)
        assertNull("Forged binding must not populate npub", parsed.npub)
        assertFalse(parsed.hasValidBinding)
        assertTrue(parsed.hasInvalidBinding)

        val truncated = FavoriteControlMessage.parse("[FAVORITED]:$npub:abc:def")
        assertNotNull(truncated)
        assertNull(truncated!!.npub)
        assertFalse(truncated.hasValidBinding)
        assertTrue(truncated.hasInvalidBinding)

        val malformedUnfav = FavoriteControlMessage.parse("[UNFAVORITED]:$npub:extra")
        assertNotNull(malformedUnfav)
        assertFalse(malformedUnfav!!.isFavorite)
        assertNull(malformedUnfav.npub)
        assertFalse(malformedUnfav.hasValidBinding)
        assertTrue(malformedUnfav.hasInvalidBinding)
    }

    @Test
    fun `parses legacy 2-field favorite and unfavorite notifications`() {
        val privHex = "000000000000000000000000000000000000000000000000000000000000000b"
        val pubHex = NostrBindingProof.deriveXOnlyPublicKeyHex(privHex)!!
        val npub = Bech32.encode("npub", pubHex.hexToBytes())

        val fav = FavoriteControlMessage.parse("[FAVORITED]:$npub")
        assertNotNull(fav)
        assertTrue(fav!!.isFavorite)
        assertEquals(npub, fav.npub)
        assertFalse(fav.hasValidBinding)
        assertFalse(fav.hasInvalidBinding)

        val unfav = FavoriteControlMessage.parse("[UNFAVORITED]:$npub")
        assertNotNull(unfav)
        assertFalse(unfav!!.isFavorite)
        assertEquals(npub, unfav.npub)
        assertFalse(unfav.hasInvalidBinding)
    }

    @Test
    fun `ignores non-control text starting with favorite prefix without delimiter`() {
        assertNull(FavoriteControlMessage.parse("[FAVORITED] not a control message"))
        assertNull(FavoriteControlMessage.parse("hello world"))
    }

    private fun String.hexToBytes(): ByteArray =
        chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun ByteArray.toHex(): String =
        joinToString("") { "%02x".format(it) }
}
