package com.bitchat.android.noise

import android.util.Log
import com.bitchat.core.ChannelEncryptionException
import com.bitchat.core.ChannelEncryptionStore
import com.bitchat.core.cryptoCreateChannelKeyPacket
import com.bitchat.core.cryptoProcessChannelKeyPacket

/**
 * Channel encryption for password-protected channels backed by `bitchat-core`.
 *
 * Uses PBKDF2-HMAC-SHA256 (100,000 iterations, channel name UTF-8 salt, 256-bit key),
 * AES-256-GCM (`12-byte IV || ciphertext || 16-byte tag`), constant-time SHA-256 key
 * commitments, and zeroized key/password storage for exact iOS/Android compatibility.
 */
class NoiseChannelEncryption {

    companion object {
        private const val TAG = "NoiseChannelEncryption"
    }

    private val core = ChannelEncryptionStore()

    // MARK: - Channel Password Management

    /**
     * Set password for a channel and derive encryption key.
     */
    fun setChannelPassword(password: String, channel: String) {
        try {
            if (!core.setChannelPassword(password, channel)) {
                Log.w(TAG, "Empty password provided for channel $channel")
                return
            }
            Log.d(TAG, "Set password for channel $channel")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to set password for channel $channel: ${e.message}")
        }
    }

    /**
     * Remove password for a channel (zeroizes stored key & password in `bitchat-core`).
     */
    fun removeChannelPassword(channel: String) {
        core.removeChannelPassword(channel)
        Log.d(TAG, "Removed password for channel $channel")
    }

    /**
     * Check if we have a key for a channel.
     */
    fun hasChannelKey(channel: String): Boolean = core.hasChannelKey(channel)

    /**
     * Get channel password (if available).
     */
    fun getChannelPassword(channel: String): String? = core.getChannelPassword(channel)

    // MARK: - Encryption/Decryption

    /**
     * Encrypt a message for a channel.
     * Returns encrypted data including 12-byte IV prefix and 16-byte GCM tag.
     */
    fun encryptChannelMessage(message: String, channel: String): ByteArray {
        return try {
            core.encryptMessage(message, channel)
        } catch (e: ChannelEncryptionException.MissingChannelKey) {
            throw IllegalStateException("No key available for channel $channel", e)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to encrypt channel message: ${e.message}")
            throw e
        }
    }

    /**
     * Decrypt a message for a channel.
     * Expects data format: IV (12 bytes) + encrypted_data + auth_tag (16 bytes).
     */
    fun decryptChannelMessage(encryptedData: ByteArray, channel: String): String {
        return try {
            core.decryptMessage(encryptedData, channel)
        } catch (e: ChannelEncryptionException.MissingChannelKey) {
            throw IllegalStateException("No key available for channel $channel", e)
        } catch (e: ChannelEncryptionException.CiphertextTooShort) {
            throw IllegalArgumentException("Encrypted data too short", e)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to decrypt channel message: ${e.message}")
            throw e
        }
    }

    // MARK: - Key Verification

    /**
     * Calculate key commitment (SHA-256 hex) for verification.
     */
    fun calculateKeyCommitment(channel: String): String? =
        core.calculateKeyCommitment(channel)

    /**
     * Verify key commitment matches our derived key (constant-time in `bitchat-core`).
     */
    fun verifyKeyCommitment(channel: String, commitment: String): Boolean =
        core.verifyKeyCommitment(channel, commitment)

    // MARK: - Channel Key Sharing

    /**
     * Create channel key packet for sharing via Noise session.
     */
    fun createChannelKeyPacket(password: String, channel: String): ByteArray? {
        return try {
            cryptoCreateChannelKeyPacket(password, channel, System.currentTimeMillis())
        } catch (e: Exception) {
            Log.e(TAG, "Failed to create channel key packet: ${e.message}")
            null
        }
    }

    /**
     * Process received channel key packet.
     * Returns (channel, password) if successful.
     */
    fun processChannelKeyPacket(data: ByteArray): Pair<String, String>? {
        return try {
            cryptoProcessChannelKeyPacket(data)?.let { Pair(it.channel, it.password) }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to process channel key packet: ${e.message}")
            null
        }
    }

    // MARK: - Debug and Management

    /**
     * Get debug information.
     */
    fun getDebugInfo(): String = buildString {
        val channels = core.activeChannels()
        appendLine("=== Channel Encryption Debug ===")
        appendLine("Active channels: ${channels.size}")

        channels.forEach { channel ->
            val hasPassword = core.getChannelPassword(channel) != null
            val commitment = core.calculateKeyCommitment(channel)?.take(16)
            appendLine("  $channel: hasPassword=$hasPassword, commitment=${commitment}...")
        }
    }

    /**
     * Get list of channels with keys.
     */
    fun getActiveChannels(): Set<String> = core.activeChannels().toSet()

    /**
     * Clear all channel data (zeroizes keys & passwords in `bitchat-core`).
     */
    fun clear() {
        core.clear()
        Log.d(TAG, "Cleared all channel encryption data")
    }
}
