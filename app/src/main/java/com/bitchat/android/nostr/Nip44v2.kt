package com.bitchat.android.nostr

import com.bitchat.core.CryptoException
import com.bitchat.core.NostrException
import com.bitchat.core.UtilitiesStateStore
import com.bitchat.core.nostrNip44ConversationKey
import com.bitchat.core.nostrNip44Decrypt
import com.bitchat.core.nostrNip44Encrypt
import com.bitchat.core.nostrNip44EncryptWithNonce
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.params.KeyParameter

/**
 * Spec-compliant NIP-44 v2 authenticated encryption for Nostr interoperability
 * (Damus, Amethyst, Primal, 0xchat, and standard NIP-17/NIP-59 clients).
 *
 * Reference: https://github.com/nostr-protocol/nips/blob/master/44.md
 */
object Nip44v2 {

    sealed class Nip44v2Exception(message: String, cause: Throwable? = null) :
        IllegalArgumentException(message, cause) {
        class InvalidKeyLength(message: String = "Key must be 32 bytes") : Nip44v2Exception(message)
        class InvalidKey(message: String = "Invalid secp256k1 key") : Nip44v2Exception(message)
        class InvalidNonceLength(message: String = "Nonce must be 32 bytes") : Nip44v2Exception(message)
        class InvalidPlaintextLength(message: String = "Plaintext length out of NIP-44 bounds") :
            Nip44v2Exception(message)
        class UnsupportedVersion(val version: Int) :
            Nip44v2Exception("Unsupported NIP-44 version: $version")
        class InvalidPayload(message: String = "Invalid NIP-44 payload") : Nip44v2Exception(message)
        class InvalidMac(message: String = "Invalid NIP-44 MAC") : Nip44v2Exception(message)
        class InvalidPadding(message: String = "Invalid NIP-44 padding") : Nip44v2Exception(message)
        class InvalidUtf8(cause: Throwable? = null) : Nip44v2Exception("Invalid UTF-8 plaintext", cause)
    }

    /** Per-message expanded NIP-44 v2 key material. Call [wipe] in a `finally` block. */
    class MessageKeys(
        val chachaKey: ByteArray,
        val chachaNonce: ByteArray,
        val hmacKey: ByteArray
    ) {
        fun wipe() {
            chachaKey.fill(0)
            chachaNonce.fill(0)
            hmacKey.fill(0)
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is MessageKeys) return false
            return chachaKey.contentEquals(other.chachaKey) &&
                chachaNonce.contentEquals(other.chachaNonce) &&
                hmacKey.contentEquals(other.hmacKey)
        }

        override fun hashCode(): Int {
            var result = chachaKey.contentHashCode()
            result = 31 * result + chachaNonce.contentHashCode()
            result = 31 * result + hmacKey.contentHashCode()
            return result
        }
    }

    const val VERSION: Byte = 2
    const val MIN_PLAINTEXT_SIZE = 1
    const val MAX_PLAINTEXT_SIZE = 65_535
    const val MIN_PAYLOAD_LENGTH = 99   // 1 version + 32 nonce + 2 len + 32 min pad + 32 mac
    const val MAX_PAYLOAD_LENGTH = 65_603 // 1 version + 32 nonce + 2 len + 65536 max pad + 32 mac
    const val MIN_BASE64_LENGTH = 132
    const val MAX_BASE64_LENGTH = 87_472

    private const val KEY_LENGTH = 32
    private const val NONCE_LENGTH = 32
    private const val CHACHA_NONCE_LENGTH = 12
    private const val MAC_LENGTH = 32
    private const val EXPANDED_KEY_LENGTH = KEY_LENGTH + CHACHA_NONCE_LENGTH + MAC_LENGTH // 76

    // MARK: - Key Schedule

    /** Zeroizing 256-entry LRU shared-key cache in `bitchat-core`, cleared on panic wipe. */
    private val sharedKeyStore = UtilitiesStateStore()

    /** Clears all cached NIP-44 conversation keys and advances the cache generation (panic wipe). */
    fun clearSharedKeyCache() {
        runCatching { sharedKeyStore.commandJson("shared_key_clear", "{}") }
    }

    /**
     * Derives (or fetches from the zeroizing LRU cache) the 32-byte NIP-44 v2 conversation key
     * using secp256k1 x-only ECDH and `HKDF-Extract(salt = "nip44-v2", ikm = shared_x)` via
     * `bitchat-core`.
     */
    fun conversationKey(privateKey: ByteArray, peerXOnlyPublicKey: ByteArray): ByteArray {
        if (privateKey.size != KEY_LENGTH || peerXOnlyPublicKey.size != KEY_LENGTH) {
            throw Nip44v2Exception.InvalidKeyLength()
        }
        return try {
            val req = JsonObject().apply {
                addProperty("private_key_hex", privateKey.toHexString())
                addProperty("peer_pubkey_hex", peerXOnlyPublicKey.toHexString())
            }
            val resp = JsonParser.parseString(
                sharedKeyStore.commandJson("shared_key_get_or_derive", req.toString())
            ).asJsonObject
            val keyHex = resp.get("conversation_key_hex")?.asString
                ?: return nostrNip44ConversationKey(privateKey, peerXOnlyPublicKey)
            keyHex.hexToByteArray()
        } catch (e: CryptoException) {
            throw Nip44v2Exception.InvalidKey(e.message ?: "Invalid secp256k1 key")
        } catch (e: NostrException) {
            throw mapNostrException(e)
        }
    }

    /** Hex convenience overload for [conversationKey]. */
    fun conversationKey(privateKeyHex: String, peerXOnlyPublicKeyHex: String): ByteArray {
        val privBytes = decodeHex32(privateKeyHex)
        val pubBytes = try {
            decodeHex32(peerXOnlyPublicKeyHex)
        } catch (e: Exception) {
            privBytes.fill(0)
            throw e
        }
        return try {
            conversationKey(privBytes, pubBytes)
        } finally {
            privBytes.fill(0)
            pubBytes.fill(0)
        }
    }

    /**
     * Expands a 32-byte [conversationKey] and 32-byte [nonce] into
     * `(chachaKey: 32B, chachaNonce: 12B, hmacKey: 32B)` per RFC 5869 HKDF-Expand.
     */
    fun messageKeys(conversationKey: ByteArray, nonce: ByteArray): MessageKeys {
        if (conversationKey.size != KEY_LENGTH) throw Nip44v2Exception.InvalidKeyLength()
        if (nonce.size != NONCE_LENGTH) throw Nip44v2Exception.InvalidNonceLength()

        val okm = hkdfExpandSha256(
            prk = conversationKey,
            info = nonce,
            outputLength = EXPANDED_KEY_LENGTH
        )
        return try {
            MessageKeys(
                chachaKey = okm.copyOfRange(0, 32),
                chachaNonce = okm.copyOfRange(32, 44),
                hmacKey = okm.copyOfRange(44, 76)
            )
        } finally {
            okm.fill(0)
        }
    }

    /** RFC 5869 HKDF-Expand using HMAC-SHA256. */
    internal fun hkdfExpandSha256(prk: ByteArray, info: ByteArray, outputLength: Int): ByteArray {
        val hashLen = 32
        val n = (outputLength + hashLen - 1) / hashLen
        require(n in 1..255) { "HKDF output length out of range" }

        val okm = ByteArray(n * hashLen)
        val block = ByteArray(hashLen)
        val hmac = HMac(SHA256Digest())
        try {
            hmac.init(KeyParameter(prk))
            for (counter in 1..n) {
                hmac.reset()
                if (counter > 1) {
                    hmac.update(block, 0, hashLen)
                }
                hmac.update(info, 0, info.size)
                hmac.update(counter.toByte())
                hmac.doFinal(block, 0)
                System.arraycopy(block, 0, okm, (counter - 1) * hashLen, hashLen)
            }
            return okm.copyOf(outputLength)
        } finally {
            block.fill(0)
            okm.fill(0)
        }
    }

    // MARK: - Padding (NIP-44 exact integer formula)

    fun calcPaddedLength(unpaddedLength: Int): Int {
        if (unpaddedLength !in MIN_PLAINTEXT_SIZE..MAX_PLAINTEXT_SIZE) {
            throw Nip44v2Exception.InvalidPlaintextLength()
        }
        if (unpaddedLength <= 32) {
            return 32
        }
        // nextPower = 2^(floor(log2(unpaddedLength - 1)) + 1)
        val nextPower = 1 shl (32 - Integer.numberOfLeadingZeros(unpaddedLength - 1))
        val chunk = if (nextPower <= 256) 32 else nextPower / 8
        return chunk * (((unpaddedLength - 1) / chunk) + 1)
    }

    fun pad(plaintext: ByteArray): ByteArray {
        val len = plaintext.size
        val paddedLen = calcPaddedLength(len)
        val out = ByteArray(2 + paddedLen)
        out[0] = ((len ushr 8) and 0xFF).toByte()
        out[1] = (len and 0xFF).toByte()
        System.arraycopy(plaintext, 0, out, 2, len)
        return out
    }

    fun unpad(padded: ByteArray): ByteArray {
        if (padded.size < 2 + 32) {
            throw Nip44v2Exception.InvalidPadding()
        }
        val unpaddedLen = ((padded[0].toInt() and 0xFF) shl 8) or (padded[1].toInt() and 0xFF)
        if (unpaddedLen !in MIN_PLAINTEXT_SIZE..MAX_PLAINTEXT_SIZE) {
            throw Nip44v2Exception.InvalidPadding()
        }
        val expectedPaddedLen = calcPaddedLength(unpaddedLen)
        if (padded.size != 2 + expectedPaddedLen) {
            throw Nip44v2Exception.InvalidPadding()
        }
        var nonZeroPad = 0
        for (i in (2 + unpaddedLen) until padded.size) {
            nonZeroPad = nonZeroPad or (padded[i].toInt() and 0xFF)
        }
        if (nonZeroPad != 0) {
            throw Nip44v2Exception.InvalidPadding("Non-zero padding byte")
        }
        return padded.copyOfRange(2, 2 + unpaddedLen)
    }

    // MARK: - Encrypt & Decrypt

    /**
     * Encrypts [plaintext] using NIP-44 v2 via `bitchat-core` and returns a standard Base64 payload
     * (`0x02 || nonce(32) || ciphertext || mac(32)`).
     */
    fun encrypt(
        plaintext: String,
        conversationKey: ByteArray,
        nonce: ByteArray? = null
    ): String {
        if (conversationKey.size != KEY_LENGTH) throw Nip44v2Exception.InvalidKeyLength()
        if (nonce != null && nonce.size != NONCE_LENGTH) throw Nip44v2Exception.InvalidNonceLength()
        return try {
            if (nonce != null) {
                nostrNip44EncryptWithNonce(plaintext, conversationKey, nonce)
            } else {
                nostrNip44Encrypt(plaintext, conversationKey)
            }
        } catch (e: NostrException) {
            throw mapNostrException(e)
        }
    }

    /**
     * Decrypts a standard NIP-44 v2 Base64 [payload] using [conversationKey] via `bitchat-core`.
     * Fail-closed on unsupported version, invalid Base64, tampered MAC, invalid padding, or invalid UTF-8.
     */
    fun decrypt(payload: String, conversationKey: ByteArray): String {
        if (conversationKey.size != KEY_LENGTH) throw Nip44v2Exception.InvalidKeyLength()
        return try {
            nostrNip44Decrypt(payload, conversationKey)
        } catch (e: NostrException) {
            throw mapNostrException(e)
        }
    }

    /**
     * Cheap syntactic probe matching iOS `NIP44v2.isLikelyNIP44v2Payload`:
     * returns true when [ciphertext] looks like a standard NIP-44 v2 Base64 payload
     * (version byte `0x02` -> Base64 chars `'A'` followed by `'g'..'v'`) and NOT a legacy `v2:` envelope.
     */
    fun isLikelyNip44v2Payload(ciphertext: String): Boolean {
        if (ciphertext.startsWith("v2:") || ciphertext.startsWith("#")) return false
        if (ciphertext.length !in MIN_BASE64_LENGTH..MAX_BASE64_LENGTH) return false
        return ciphertext[0] == 'A' && ciphertext[1] in 'g'..'v'
    }

    // MARK: - Internals

    private fun mapNostrException(e: NostrException): Nip44v2Exception = when (e) {
        is NostrException.InvalidPrivateKey, is NostrException.InvalidPublicKey ->
            Nip44v2Exception.InvalidKey(e.message ?: "Invalid secp256k1 key")
        is NostrException.InvalidNonceLength -> Nip44v2Exception.InvalidNonceLength()
        is NostrException.InvalidPlaintextLength -> Nip44v2Exception.InvalidPlaintextLength()
        is NostrException.UnsupportedNip44Version ->
            Nip44v2Exception.UnsupportedVersion(e.version.toInt() and 0xFF)
        is NostrException.InvalidMac -> Nip44v2Exception.InvalidMac()
        is NostrException.InvalidPadding -> Nip44v2Exception.InvalidPadding()
        is NostrException.InvalidUtf8 -> Nip44v2Exception.InvalidUtf8(e)
        else -> Nip44v2Exception.InvalidPayload(e.message ?: "Invalid NIP-44 payload")
    }

    private fun decodeHex32(hex: String): ByteArray {
        if (hex.length != 64) throw Nip44v2Exception.InvalidKeyLength()
        return try {
            hex.hexToByteArray()
        } catch (_: Exception) {
            throw Nip44v2Exception.InvalidKey("Invalid hex key encoding")
        }
    }
}
