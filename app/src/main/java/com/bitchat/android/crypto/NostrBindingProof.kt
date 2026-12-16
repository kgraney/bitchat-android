package com.bitchat.android.crypto

import com.bitchat.android.nostr.Bech32
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.math.ec.ECPoint
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Pure-Kotlin BIP-340 Schnorr binding proofs compatible with iOS `FriendInvite`.
 *
 * Lives in `crypto/` (shared with `:wear`) so mesh packet handlers can verify
 * signed `[FAVORITED]:<npub>:<noise>:<sign>:<sig>` and `NOSTR_ROUTE_EXCHANGE`
 * bindings without depending on phone-only `nostr/` services.
 */
object NostrBindingProof {
    private val BINDING_DOMAIN = "bitchat-invite-v1".toByteArray(Charsets.UTF_8)
    private const val NOISE_KEY_SIZE = 32
    private const val SIGNING_KEY_SIZE = 32
    private const val SIGNATURE_SIZE = 64

    private val secp256k1Curve = CustomNamedCurves.getByName("secp256k1")
    private val secp256k1Params = ECDomainParameters(
        secp256k1Curve.curve,
        secp256k1Curve.g,
        secp256k1Curve.n,
        secp256k1Curve.h
    )
    private val fieldPrime: BigInteger = secp256k1Params.curve.field.characteristic
    private val curveOrder: BigInteger = secp256k1Params.n
    private val secureRandom = SecureRandom()

    data class VerifiedFavoriteBinding(
        val npub: String,
        val nostrPubkeyHex: String,
        val noisePublicKey: ByteArray,
        val signingPublicKey: ByteArray,
        val signature: ByteArray
    )

    /**
     * SHA-256("bitchat-invite-v1" || noisePublicKey || signingPublicKey),
     * matching iOS `FriendInvite.bindingDigest(noisePublicKey:signingPublicKey:)`.
     */
    fun bindingDigest(noisePublicKey: ByteArray, signingPublicKey: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(BINDING_DOMAIN)
        md.update(noisePublicKey)
        md.update(signingPublicKey)
        return md.digest()
    }

    /**
     * Derives the 32-byte x-only secp256k1 public key hex for `nostrPrivateKeyHex`,
     * or returns null if the private key is not a valid scalar in `[1, n - 1]`.
     */
    fun deriveXOnlyPublicKeyHex(nostrPrivateKeyHex: String): String? {
        val privBytes = hexToBytes(nostrPrivateKeyHex.trim()) ?: return null
        if (privBytes.size != 32) return null
        val d0 = BigInteger(1, privBytes)
        if (d0 <= BigInteger.ZERO || d0 >= curveOrder) return null
        val pPoint = secp256k1Params.g.multiply(d0).normalize()
        if (pPoint.isInfinity) return null
        return to32Bytes(pPoint.xCoord.toBigInteger()).joinToString("") { "%02x".format(it) }
    }

    /**
     * Creates a 64-byte BIP-340 Schnorr signature binding `(noisePublicKey, signingPublicKey)`
     * to the Nostr secp256k1 private key (`nostrPrivateKeyHex`).
     */
    fun signBinding(
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
        nostrPrivateKeyHex: String,
        auxRand: ByteArray? = null
    ): ByteArray? {
        if (noisePublicKey.size != NOISE_KEY_SIZE || signingPublicKey.size != SIGNING_KEY_SIZE) return null
        val privBytes = hexToBytes(nostrPrivateKeyHex) ?: return null
        if (privBytes.size != 32) return null
        val digest = bindingDigest(noisePublicKey, signingPublicKey)
        return schnorrSign(digest, privBytes, auxRand)
    }

    /**
     * Verifies a 64-byte BIP-340 Schnorr signature by `nostrNpub` over
     * `bindingDigest(noisePublicKey, signingPublicKey)`.
     */
    fun verifyBinding(
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
        nostrNpub: String,
        signature: ByteArray
    ): Boolean {
        if (noisePublicKey.size != NOISE_KEY_SIZE ||
            signingPublicKey.size != SIGNING_KEY_SIZE ||
            signature.size != SIGNATURE_SIZE
        ) {
            return false
        }
        val (hrp, xonlyPubkey) = try {
            Bech32.decode(nostrNpub.trim().lowercase())
        } catch (_: Exception) {
            return false
        }
        if (hrp != "npub" || xonlyPubkey.size != 32) return false
        val digest = bindingDigest(noisePublicKey, signingPublicKey)
        return schnorrVerify(digest, signature, xonlyPubkey)
    }

    fun encodeSignedFavoritePayload(
        npub: String,
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
        signature: ByteArray
    ): String {
        val k = base64UrlEncode(noisePublicKey)
        val s = base64UrlEncode(signingPublicKey)
        val b = base64UrlEncode(signature)
        return "[FAVORITED]:$npub:$k:$s:$b"
    }

    /**
     * Parses and verifies an iOS/Android 5-field signed `[FAVORITED]` bundle:
     * `[FAVORITED]:<npub>:<b64url(noiseKey)>:<b64url(signKey)>:<b64url(schnorrSig)>`.
     */
    fun parseAndVerifySignedFavoritePayload(
        content: String,
        expectedSenderPubkeyHex: String? = null
    ): VerifiedFavoriteBinding? {
        val trimmed = content.trim()
        if (!trimmed.startsWith("[FAVORITED]:")) return null
        val parts = trimmed.split(":")
        if (parts.size < 5) return null

        val rawNpub = parts[1].trim().lowercase()
        val (hrp, xonlyPubkey) = try {
            Bech32.decode(rawNpub)
        } catch (_: Exception) {
            return null
        }
        if (hrp != "npub" || xonlyPubkey.size != 32) return null

        val pubkeyHex = xonlyPubkey.joinToString("") { "%02x".format(it) }
        if (!expectedSenderPubkeyHex.isNullOrBlank() &&
            !pubkeyHex.equals(expectedSenderPubkeyHex.trim(), ignoreCase = true)
        ) {
            return null
        }

        val noiseKey = base64UrlDecode(parts[2].trim()) ?: return null
        val signingKey = base64UrlDecode(parts[3].trim()) ?: return null
        val signature = base64UrlDecode(parts[4].trim()) ?: return null
        if (noiseKey.size != NOISE_KEY_SIZE ||
            signingKey.size != SIGNING_KEY_SIZE ||
            signature.size != SIGNATURE_SIZE
        ) {
            return null
        }

        val digest = bindingDigest(noiseKey, signingKey)
        if (!schnorrVerify(digest, signature, xonlyPubkey)) return null

        return VerifiedFavoriteBinding(
            npub = rawNpub,
            nostrPubkeyHex = pubkeyHex,
            noisePublicKey = noiseKey,
            signingPublicKey = signingKey,
            signature = signature
        )
    }

    internal fun schnorrSign(
        messageHash: ByteArray,
        privateKeyBytes: ByteArray,
        auxRandOverride: ByteArray? = null
    ): ByteArray? {
        return try {
            if (messageHash.size != 32 || privateKeyBytes.size != 32) return null
            val d0 = BigInteger(1, privateKeyBytes)
            if (d0 <= BigInteger.ZERO || d0 >= curveOrder) return null

            val pPoint = secp256k1Params.g.multiply(d0).normalize()
            if (pPoint.isInfinity) return null
            val d = if (hasEvenY(pPoint)) d0 else curveOrder.subtract(d0)
            val pk = to32Bytes(pPoint.xCoord.toBigInteger())

            val aux = auxRandOverride?.also {
                if (it.size != 32) return null
            } ?: ByteArray(32).also { secureRandom.nextBytes(it) }

            val dBytes = to32Bytes(d)
            val auxHash = taggedHash("BIP0340/aux", aux)
            val t = ByteArray(32) { i -> (dBytes[i].toInt() xor auxHash[i].toInt()).toByte() }
            val rand = taggedHash("BIP0340/nonce", t + pk + messageHash)
            val k0 = BigInteger(1, rand).mod(curveOrder)
            if (k0 == BigInteger.ZERO) return null

            val rPoint = secp256k1Params.g.multiply(k0).normalize()
            if (rPoint.isInfinity) return null
            val k = if (hasEvenY(rPoint)) k0 else curveOrder.subtract(k0)
            val r = to32Bytes(rPoint.xCoord.toBigInteger())

            val e = BigInteger(1, taggedHash("BIP0340/challenge", r + pk + messageHash)).mod(curveOrder)
            val s = k.add(e.multiply(d)).mod(curveOrder)
            r + to32Bytes(s)
        } catch (_: Exception) {
            null
        }
    }

    internal fun schnorrVerify(
        messageHash: ByteArray,
        signature: ByteArray,
        xonlyPubkey: ByteArray
    ): Boolean {
        return try {
            if (messageHash.size != 32 || signature.size != 64 || xonlyPubkey.size != 32) return false
            val r = signature.copyOfRange(0, 32)
            val s = BigInteger(1, signature.copyOfRange(32, 64))
            val rInt = BigInteger(1, r)
            if (rInt >= fieldPrime || s >= curveOrder) return false

            val pPoint = liftX(xonlyPubkey) ?: return false
            val e = BigInteger(1, taggedHash("BIP0340/challenge", r + xonlyPubkey + messageHash)).mod(curveOrder)
            val rPoint = secp256k1Params.g.multiply(s).subtract(pPoint.multiply(e)).normalize()
            if (rPoint.isInfinity || !hasEvenY(rPoint)) return false

            val computedR = to32Bytes(rPoint.xCoord.toBigInteger())
            r.contentEquals(computedR)
        } catch (_: Exception) {
            false
        }
    }

    private fun liftX(xBytes: ByteArray): ECPoint? {
        val x = BigInteger(1, xBytes)
        if (x >= fieldPrime) return null
        val encoded = ByteArray(33)
        encoded[0] = 0x02 // Even Y
        System.arraycopy(xBytes, 0, encoded, 1, 32)
        val point = secp256k1Params.curve.decodePoint(encoded).normalize()
        if (point.isInfinity || !hasEvenY(point)) return null
        return point
    }

    private fun hasEvenY(point: ECPoint): Boolean =
        !point.yCoord.toBigInteger().testBit(0)

    private fun taggedHash(tag: String, data: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val tagHash = md.digest(tag.toByteArray(Charsets.UTF_8))
        md.reset()
        md.update(tagHash)
        md.update(tagHash)
        md.update(data)
        return md.digest()
    }

    private fun to32Bytes(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(32)
        if (raw.size <= 32) {
            System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
        } else {
            System.arraycopy(raw, raw.size - 32, out, 0, 32)
        }
        return out
    }

    private fun hexToBytes(hex: String): ByteArray? {
        if (hex.length % 2 != 0) return null
        return try {
            ByteArray(hex.length / 2) { i ->
                hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
        } catch (_: Exception) {
            null
        }
    }

    private const val B64URL_ALPHABET =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    fun base64UrlEncode(input: ByteArray): String {
        if (input.isEmpty()) return ""
        val sb = StringBuilder((input.size * 4 + 2) / 3)
        var i = 0
        while (i < input.size) {
            val b0 = input[i++].toInt() and 0xFF
            val hasB1 = i < input.size
            val b1 = if (hasB1) input[i++].toInt() and 0xFF else 0
            val hasB2 = i < input.size
            val b2 = if (hasB2) input[i++].toInt() and 0xFF else 0

            sb.append(B64URL_ALPHABET[(b0 ushr 2) and 0x3F])
            sb.append(B64URL_ALPHABET[((b0 shl 4) or (b1 ushr 4)) and 0x3F])
            if (hasB1) {
                sb.append(B64URL_ALPHABET[((b1 shl 2) or (b2 ushr 6)) and 0x3F])
            }
            if (hasB2) {
                sb.append(B64URL_ALPHABET[b2 and 0x3F])
            }
        }
        return sb.toString()
    }

    fun base64UrlDecode(input: String): ByteArray? {
        val clean = input.trim().trimEnd('=')
        if (clean.isEmpty()) return ByteArray(0)
        if (clean.length % 4 == 1) return null
        val out = ByteArray((clean.length * 3) / 4)
        var outPos = 0
        var i = 0
        while (i < clean.length) {
            val c0 = decodeB64UrlChar(clean[i++])
            val c1 = if (i < clean.length) decodeB64UrlChar(clean[i++]) else -1
            if (c0 < 0 || c1 < 0) return null
            out[outPos++] = ((c0 shl 2) or (c1 ushr 4)).toByte()
            if (i < clean.length) {
                val c2 = decodeB64UrlChar(clean[i++])
                if (c2 < 0) return null
                out[outPos++] = (((c1 and 0x0F) shl 4) or (c2 ushr 2)).toByte()
                if (i < clean.length) {
                    val c3 = decodeB64UrlChar(clean[i++])
                    if (c3 < 0) return null
                    out[outPos++] = (((c2 and 0x03) shl 6) or c3).toByte()
                }
            }
        }
        return out.copyOf(outPos)
    }

    private fun decodeB64UrlChar(c: Char): Int = when (c) {
        in 'A'..'Z' -> c - 'A'
        in 'a'..'z' -> c - 'a' + 26
        in '0'..'9' -> c - '0' + 52
        '-', '+' -> 62
        '_', '/' -> 63
        else -> -1
    }
}
