package com.bitchat.android.nostr

import com.bitchat.android.util.dataFromHexString
import com.bitchat.core.nostrDecryptLegacyV2WithLimit
import com.bitchat.core.nostrDerivePublicKeyHex
import com.bitchat.core.nostrEncryptLegacyV2WithLimit
import com.bitchat.core.nostrGenerateKeypair
import com.bitchat.core.nostrIsValidPrivateKeyHex
import com.bitchat.core.nostrNip44ConversationKey
import java.security.SecureRandom

/**
 * Cryptographic utilities for Nostr protocol, backed by shared Rust `bitchat-core`.
 */
object NostrCrypto {

    const val NIP17_DEFAULT_MAX_PAST_SECONDS = 79_200
    const val MAXIMUM_LEGACY_ENVELOPE_CIPHERTEXT_BYTES = 640 * 1024
    private val HEX_64_REGEX = Regex("^[0-9a-fA-F]{64}$")
    private val CURVE_VALIDATION_SCALAR = ByteArray(32).apply { this[31] = 1 }

    private val secureRandom = SecureRandom()

    /**
     * Generate secp256k1 key pair via `bitchat-core`.
     * Returns (privateKeyHex, publicKeyHex)
     */
    fun generateKeyPair(): Pair<String, String> {
        val kp = nostrGenerateKeypair()
        return Pair(kp.privateKeyHex, kp.publicKeyHex)
    }

    /**
     * Derive public key from private key via `bitchat-core`.
     * Returns x-only public key (32 bytes hex)
     */
    fun derivePublicKey(privateKeyHex: String): String =
        nostrDerivePublicKeyHex(privateKeyHex)

    /**
     * BitChat legacy `v2:` envelope encryption using XChaCha20-Poly1305 via `bitchat-core`.
     *
     * Note: This is NOT standard NIP-44 v2 (which runs in `bitchat-core` via `nostrNip44*`).
     * Retained for backward compatibility with deployed BitChat clients.
     */
    fun encryptLegacyBitChatEnvelope(
        plaintext: String,
        recipientPublicKeyHex: String,
        senderPrivateKeyHex: String
    ): String {
        val senderPriv = decodeHex(senderPrivateKeyHex)
        val recipientPub = decodeHex(recipientPublicKeyHex)
        return try {
            nostrEncryptLegacyV2WithLimit(
                plaintext = plaintext,
                senderPrivateKey = senderPriv,
                recipientXonlyPubkey = recipientPub,
                maxCiphertextBytes = MAXIMUM_LEGACY_ENVELOPE_CIPHERTEXT_BYTES.toUInt()
            )
        } catch (e: Exception) {
            throw RuntimeException("Legacy BitChat v2 envelope encryption failed: ${e.message}", e)
        } finally {
            senderPriv.fill(0)
        }
    }

    /**
     * BitChat legacy `v2:` envelope decryption using XChaCha20-Poly1305 via `bitchat-core`.
     */
    fun decryptLegacyBitChatEnvelope(
        ciphertext: String,
        senderPublicKeyHex: String,
        recipientPrivateKeyHex: String
    ): String {
        val recipientPriv = decodeHex(recipientPrivateKeyHex)
        val senderPub = decodeHex(senderPublicKeyHex)
        return try {
            nostrDecryptLegacyV2WithLimit(
                ciphertext = ciphertext,
                recipientPrivateKey = recipientPriv,
                senderXonlyPubkey = senderPub,
                maxCiphertextBytes = MAXIMUM_LEGACY_ENVELOPE_CIPHERTEXT_BYTES.toUInt()
            )
        } catch (e: Exception) {
            throw RuntimeException("Legacy BitChat v2 envelope decryption failed: ${e.message}", e)
        } finally {
            recipientPriv.fill(0)
        }
    }

    /**
     * Compatibility alias for [encryptLegacyBitChatEnvelope].
     * Does NOT implement standard NIP-44 v2.
     */
    fun encryptNIP44(
        plaintext: String,
        recipientPublicKeyHex: String,
        senderPrivateKeyHex: String
    ): String = encryptLegacyBitChatEnvelope(plaintext, recipientPublicKeyHex, senderPrivateKeyHex)

    /**
     * Random timestamp in the past, defaulting to 22 hours to leave 2 hours of slack inside iOS's 24-hour lookback.
     */
    fun randomizeTimestampUpToPast(maxPastSeconds: Int = NIP17_DEFAULT_MAX_PAST_SECONDS): Int {
        val now = (System.currentTimeMillis() / 1000).toInt()
        val offset = if (maxPastSeconds > 0) secureRandom.nextInt(maxPastSeconds + 1) else 0
        return now - offset
    }

    /**
     * Validate secp256k1 private key via `bitchat-core`.
     */
    fun isValidPrivateKey(privateKeyHex: String): Boolean =
        nostrIsValidPrivateKeyHex(privateKeyHex)

    /**
     * Validate x-only secp256k1 public key via `bitchat-core`.
     */
    fun isValidPublicKey(publicKeyHex: String): Boolean {
        if (!HEX_64_REGEX.matches(publicKeyHex)) return false
        return try {
            val conv = nostrNip44ConversationKey(
                CURVE_VALIDATION_SCALAR,
                decodeHex(publicKeyHex)
            )
            conv.fill(0)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun decodeHex(hex: String): ByteArray =
        hex.dataFromHexString() ?: throw IllegalArgumentException("Invalid hex string")
}
