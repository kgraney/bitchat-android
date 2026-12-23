package com.bitchat.android.groups

import com.bitchat.android.nostr.NostrIdentity
import com.bitchat.core.GroupCryptoException as CoreGroupCryptoException
import com.bitchat.core.GroupMessageEnvelope as CoreGroupMessageEnvelope
import com.bitchat.core.cryptoEd25519Verify
import com.bitchat.core.groupCrewTelemetrySigningContent
import com.bitchat.core.groupDecodeEnvelope
import com.bitchat.core.groupEncodeEnvelope
import com.bitchat.core.groupMakeNostrBindingWithEd25519Sig
import com.bitchat.core.groupMessageSigningPreimages
import com.bitchat.core.groupNostrBindingContent
import com.bitchat.core.groupOpenMessage
import com.bitchat.core.groupSealMessageWithSignatures
import com.bitchat.core.groupVerifyNostrBinding
import java.security.SecureRandom

/** Cleartext framing of a group message, encoded/decoded via `bitchat-core`. */
class GroupMessageEnvelope(
    val groupID: ByteArray,
    val epoch: Long,
    val nonce: ByteArray,
    /** ChaCha20-Poly1305 ciphertext followed by its 16-byte tag. */
    val ciphertext: ByteArray,
    /**
     * Set on Crew Mode pins without text (field `0x05`), so that a receiver can skip alerting
     * before it decrypts anything. It is a hint only: the decrypted message decides what is shown.
     */
    val isSilentTelemetry: Boolean = false
) {
    internal fun toCore(): CoreGroupMessageEnvelope = CoreGroupMessageEnvelope(
        groupId = groupID,
        epoch = epoch.toUInt(),
        nonce = nonce,
        ciphertext = ciphertext,
        isSilentTelemetry = isSilentTelemetry
    )

    fun encode(): ByteArray = groupEncodeEnvelope(toCore())

    companion object {
        fun decode(data: ByteArray): GroupMessageEnvelope? =
            groupDecodeEnvelope(data)?.let { core ->
                GroupMessageEnvelope(
                    groupID = core.groupId,
                    epoch = core.epoch.toLong(),
                    nonce = core.nonce,
                    ciphertext = core.ciphertext,
                    isSilentTelemetry = core.isSilentTelemetry
                )
            }
    }
}

sealed class GroupCryptoException(message: String) : Exception(message) {
    class MalformedPayload : GroupCryptoException("malformed group payload")
    class SigningFailed : GroupCryptoException("group message signing failed")
    class SealFailed : GroupCryptoException("group message sealing failed")
    class DecryptionFailed : GroupCryptoException("group message decryption failed")
    class BadSenderSignature : GroupCryptoException("bad group sender signature")
}

/** Group message AEAD seal/open, Ed25519 signing/verification, and Nostr binding via `bitchat-core`. */
object GroupCrypto {
    private val random = SecureRandom()

    @Throws(GroupCryptoException::class)
    fun sealMessage(
        content: String,
        messageID: String,
        senderNickname: String,
        senderSigningKey: ByteArray,
        senderNostrBinding: SignedNostrBinding?,
        timestampMs: Long,
        groupID: ByteArray,
        epoch: Long,
        key: ByteArray,
        crew: CrewTelemetry? = null,
        nonce: ByteArray = ByteArray(12).also(random::nextBytes),
        sign: (ByteArray) -> ByteArray?
    ): ByteArray {
        val coreCrew = crew?.toCore()
        val preimages = try {
            groupMessageSigningPreimages(
                groupId = groupID,
                epoch = epoch.toUInt(),
                messageId = messageID,
                senderNickname = senderNickname,
                timestampMs = timestampMs,
                content = content,
                crew = coreCrew
            )
        } catch (error: CoreGroupCryptoException) {
            throw mapError(error)
        }

        val telemetrySignature = preimages.crewTelemetryPreimage?.let { preimage ->
            sign(preimage)?.takeIf { it.size == 64 } ?: throw GroupCryptoException.SigningFailed()
        }
        val signature = sign(preimages.signatureV2Preimage)?.takeIf { it.size == 64 }
        val legacySignature = sign(preimages.legacyV1Preimage)?.takeIf { it.size == 64 }
        if (signature == null || legacySignature == null) {
            throw GroupCryptoException.SigningFailed()
        }

        return try {
            groupSealMessageWithSignatures(
                content = content,
                messageId = messageID,
                senderNickname = senderNickname,
                senderSigningKey = senderSigningKey,
                senderNostrBinding = senderNostrBinding?.toCore(),
                timestampMs = timestampMs,
                groupId = groupID,
                epoch = epoch.toUInt(),
                key = key,
                crew = coreCrew,
                nonce = nonce,
                signatureV2 = signature,
                legacySignatureV1 = legacySignature,
                telemetrySignature = telemetrySignature
            )
        } catch (error: CoreGroupCryptoException) {
            throw mapError(error)
        }
    }

    /**
     * Decrypts a message and verifies its author's signature. The caller must still check that the
     * author is in the roster: any holder of the group key can encrypt under a key of their own.
     */
    @Throws(GroupCryptoException::class)
    fun openMessage(envelope: GroupMessageEnvelope, key: ByteArray): GroupMessagePlaintext = try {
        val opened = groupOpenMessage(envelope.toCore(), key)
        GroupMessagePlaintext(
            messageID = opened.messageId,
            senderSigningKey = opened.senderSigningKey,
            senderNickname = opened.senderNickname,
            timestampMs = opened.timestampMs,
            content = opened.content,
            senderNostrPubkeyHex = opened.senderNostrPubkeyHex,
            crew = opened.crew?.let(CrewTelemetry::fromCore)
        )
    } catch (error: CoreGroupCryptoException) {
        throw mapError(error)
    }

    fun makeNostrBinding(
        signingKey: ByteArray,
        identity: NostrIdentity,
        sign: (ByteArray) -> ByteArray?
    ): SignedNostrBinding? {
        val pubkey = fixedHex(identity.publicKeyHex) ?: return null
        val privkey = fixedHex(identity.privateKeyHex) ?: return null
        val content = groupNostrBindingContent(signingKey, pubkey) ?: return null
        val ed25519 = sign(content)?.takeIf { it.size == 64 } ?: return null
        return groupMakeNostrBindingWithEd25519Sig(signingKey, ed25519, privkey)
            ?.let(SignedNostrBinding::fromCore)
    }

    /** Both keys must sign, so neither a member nor a relay can claim someone else's key. */
    fun verifyNostrBinding(binding: SignedNostrBinding, signingKey: ByteArray): Boolean =
        groupVerifyNostrBinding(binding.toCore(), signingKey)

    fun verify(signature: ByteArray, data: ByteArray, publicKey: ByteArray): Boolean {
        if (signature.size != 64 || publicKey.size != 32) return false
        return cryptoEd25519Verify(publicKey, data, signature)
    }

    internal fun crewTelemetrySigningContent(
        groupID: ByteArray,
        epoch: Long,
        messageID: String,
        timestampMs: Long,
        locationBytes: ByteArray?,
        checkInBytes: ByteArray?
    ): ByteArray = requireNotNull(
        groupCrewTelemetrySigningContent(
            groupId = groupID,
            epoch = epoch.toUInt(),
            messageId = messageID,
            timestampMs = timestampMs,
            locationBytes = locationBytes,
            checkInBytes = checkInBytes
        )
    )

    private fun mapError(error: CoreGroupCryptoException): GroupCryptoException = when (error) {
        is CoreGroupCryptoException.MalformedPayload -> GroupCryptoException.MalformedPayload()
        is CoreGroupCryptoException.SigningFailed -> GroupCryptoException.SigningFailed()
        is CoreGroupCryptoException.SealFailed -> GroupCryptoException.SealFailed()
        is CoreGroupCryptoException.DecryptionFailed -> GroupCryptoException.DecryptionFailed()
        is CoreGroupCryptoException.BadSenderSignature -> GroupCryptoException.BadSenderSignature()
    }
}
