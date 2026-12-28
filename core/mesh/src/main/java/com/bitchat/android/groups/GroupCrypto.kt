package com.bitchat.android.groups

import com.bitchat.android.features.voice.LiveVoiceManager
import com.bitchat.android.model.RemoteMediaReference
import com.bitchat.android.nostr.NostrKeys
import com.bitchat.android.util.dataFromHexString
import com.bitchat.core.GroupCryptoException as CoreGroupCryptoException
import com.bitchat.core.GroupMessageEnvelope as CoreGroupMessageEnvelope
import com.bitchat.core.GroupTlvField as CoreGroupTlvField
import com.bitchat.core.cryptoEd25519Verify
import com.bitchat.core.groupCrewTelemetrySigningContent
import com.bitchat.core.groupDecodeEnvelope
import com.bitchat.core.groupEncodeEnvelope
import com.bitchat.core.groupEncodeTlv
import com.bitchat.core.groupMakeNostrBindingWithEd25519Sig
import com.bitchat.core.groupMessageSigningPreimages
import com.bitchat.core.groupNostrBindingContent
import com.bitchat.core.groupOpenMessage
import com.bitchat.core.groupParseTlv
import com.bitchat.core.groupSealMessageWithSignatures
import com.bitchat.core.groupShouldIncludeNostrBinding
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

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
    private const val FIELD_MESSAGE_ID = 0x01
    private const val FIELD_SENDER_SIGNING_KEY = 0x02
    private const val FIELD_SENDER_NICKNAME = 0x03
    private const val FIELD_TIMESTAMP = 0x04
    private const val FIELD_CONTENT = 0x05
    private const val FIELD_IOS_LEGACY_SIGNATURE = 0x06
    private const val FIELD_NOSTR_PUBKEY = 0x07
    private const val FIELD_NOSTR_ED25519_SIGNATURE = 0x08
    private const val FIELD_NOSTR_SCHNORR_SIGNATURE = 0x09
    private const val FIELD_CREW_LOCATION = 0x0a
    private const val FIELD_CREW_CHECK_IN = 0x0b
    private const val FIELD_CREW_TELEMETRY_SIGNATURE = 0x0c
    private const val FIELD_SIGNATURE_V2 = 0x0d
    private const val FIELD_WALKIE_PTT = 0x0e
    private const val FIELD_WALKIE_PTT_SIGNATURE = 0x0f

    private val WALKIE_PTT_DOMAIN = "bitchat-walkie-v1".toByteArray()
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
        walkiePtt: WalkiePttPayload? = null,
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
        val walkiePttBytes = walkiePtt?.encode()
        val walkiePttSignature = if (walkiePttBytes != null) {
            sign(
                walkiePttSigningContent(groupID, epoch, messageID, timestampMs, walkiePttBytes)
            )?.takeIf { it.size == 64 } ?: throw GroupCryptoException.SigningFailed()
        } else {
            null
        }
        val signature = sign(preimages.signatureV2Preimage)?.takeIf { it.size == 64 }
        val legacySignature = sign(preimages.legacyV1Preimage)?.takeIf { it.size == 64 }
        if (signature == null || legacySignature == null) {
            throw GroupCryptoException.SigningFailed()
        }

        if (walkiePttBytes == null) {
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

        // `bitchat-core` does not yet carry Walkie PTT fields 0x0E/0x0F in
        // `groupSealMessageWithSignatures`, so assemble the inner TLV via `groupEncodeTlv`
        // and wrap the envelope via `groupEncodeEnvelope` while keeping exact wire parity.
        return try {
            val fields = mutableListOf(
                CoreGroupTlvField(FIELD_MESSAGE_ID.toUByte(), messageID.toByteArray()),
                CoreGroupTlvField(FIELD_SENDER_SIGNING_KEY.toUByte(), senderSigningKey),
                CoreGroupTlvField(FIELD_SENDER_NICKNAME.toUByte(), senderNickname.toByteArray()),
                CoreGroupTlvField(FIELD_TIMESTAMP.toUByte(), timestampData(timestampMs)),
                CoreGroupTlvField(FIELD_CONTENT.toUByte(), content.toByteArray()),
                CoreGroupTlvField(FIELD_IOS_LEGACY_SIGNATURE.toUByte(), legacySignature),
                CoreGroupTlvField(FIELD_SIGNATURE_V2.toUByte(), signature)
            )
            if (groupShouldIncludeNostrBinding(coreCrew)) {
                senderNostrBinding?.let {
                    fields += CoreGroupTlvField(FIELD_NOSTR_PUBKEY.toUByte(), it.nostrPubkey)
                    fields += CoreGroupTlvField(FIELD_NOSTR_ED25519_SIGNATURE.toUByte(), it.ed25519Signature)
                    fields += CoreGroupTlvField(FIELD_NOSTR_SCHNORR_SIGNATURE.toUByte(), it.schnorrSignature)
                }
            }
            crew?.location?.encode()?.let {
                fields += CoreGroupTlvField(FIELD_CREW_LOCATION.toUByte(), it)
            }
            crew?.checkIn?.encode()?.let {
                fields += CoreGroupTlvField(FIELD_CREW_CHECK_IN.toUByte(), it)
            }
            telemetrySignature?.let {
                fields += CoreGroupTlvField(FIELD_CREW_TELEMETRY_SIGNATURE.toUByte(), it)
            }
            fields += CoreGroupTlvField(FIELD_WALKIE_PTT.toUByte(), walkiePttBytes)
            fields += CoreGroupTlvField(FIELD_WALKIE_PTT_SIGNATURE.toUByte(), requireNotNull(walkiePttSignature))

            val innerTlv = groupEncodeTlv(fields)
            val ciphertext = crypt(
                encrypt = true,
                key = key,
                nonce = nonce,
                aad = additionalData(groupID, epoch),
                input = innerTlv
            )
            GroupMessageEnvelope(
                groupID = groupID,
                epoch = epoch,
                nonce = nonce,
                ciphertext = ciphertext,
                isSilentTelemetry = content.isBlank() && crew?.location != null && crew.checkIn == null
            ).encode()
        } catch (_: Exception) {
            throw GroupCryptoException.SealFailed()
        }
    }

    /**
     * Decrypts a message and verifies its author's signature. The caller must still check that the
     * author is in the roster: any holder of the group key can encrypt under a key of their own.
     */
    @Throws(GroupCryptoException::class)
    fun openMessage(envelope: GroupMessageEnvelope, key: ByteArray): GroupMessagePlaintext = try {
        val opened = groupOpenMessage(envelope.toCore(), key)
        val (walkiePtt, hasWalkiePttExtension) = extractWalkiePtt(
            envelope = envelope,
            key = key,
            messageID = opened.messageId,
            timestampMs = opened.timestampMs,
            content = opened.content,
            senderSigningKey = opened.senderSigningKey
        )
        GroupMessagePlaintext(
            messageID = opened.messageId,
            senderSigningKey = opened.senderSigningKey,
            senderNickname = opened.senderNickname,
            timestampMs = opened.timestampMs,
            content = opened.content,
            senderNostrPubkeyHex = opened.senderNostrPubkeyHex,
            crew = opened.crew?.let(CrewTelemetry::fromCore),
            walkiePtt = walkiePtt,
            hasWalkiePttExtension = hasWalkiePttExtension
        )
    } catch (error: CoreGroupCryptoException) {
        throw mapError(error)
    }

    fun makeNostrBinding(
        signingKey: ByteArray,
        identity: NostrKeys,
        sign: (ByteArray) -> ByteArray?
    ): SignedNostrBinding? {
        val pubkey = fixedHex(identity.publicKeyHex) ?: return null
        val privkey = fixedHex(identity.privateKeyHex) ?: return null
        val content = groupNostrBindingContent(signingKey, pubkey) ?: return null
        val ed25519 = sign(content)?.takeIf { it.size == 64 } ?: return null
        return groupMakeNostrBindingWithEd25519Sig(signingKey, ed25519, privkey)
            ?.let(SignedNostrBinding::fromCore)
    }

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

    /** Bytes covered by a Walkie PTT v1 signature, binding the burst metadata to this message. */
    internal fun walkiePttSigningContent(
        groupID: ByteArray,
        epoch: Long,
        messageID: String,
        timestampMs: Long,
        pttBytes: ByteArray
    ): ByteArray {
        require(pttBytes.size <= 0xFF)
        val messageIDBytes = messageID.toByteArray()
        return ByteBuffer.allocate(
            WALKIE_PTT_DOMAIN.size + groupID.size + 4 + 4 + messageIDBytes.size + 8 + 1 + pttBytes.size
        ).apply {
            put(WALKIE_PTT_DOMAIN)
            put(groupID)
            putInt(epoch.toInt())
            putInt(messageIDBytes.size)
            put(messageIDBytes)
            putLong(timestampMs)
            put(pttBytes.size.toByte())
            put(pttBytes)
        }.array()
    }

    /**
     * Extracts and verifies optional Walkie PTT v1 extension fields (`0x0E` / `0x0F`) from an
     * envelope already authenticated by `bitchat-core`'s [groupOpenMessage].
     */
    private fun extractWalkiePtt(
        envelope: GroupMessageEnvelope,
        key: ByteArray,
        messageID: String,
        timestampMs: Long,
        content: String,
        senderSigningKey: ByteArray
    ): Pair<WalkiePttPayload?, Boolean> {
        val inner = try {
            crypt(
                encrypt = false,
                key = key,
                nonce = envelope.nonce,
                aad = additionalData(envelope.groupID, envelope.epoch),
                input = envelope.ciphertext
            )
        } catch (_: Exception) {
            return null to false
        }
        val parsed = groupParseTlv(inner) ?: return null to false
        val hasWalkiePttExtension = parsed.any {
            val tag = it.fieldType.toInt()
            tag == FIELD_WALKIE_PTT || tag == FIELD_WALKIE_PTT_SIGNATURE
        }
        if (!hasWalkiePttExtension) return null to false

        fun lastField(field: Int, size: Int) =
            parsed.lastOrNull { it.fieldType.toInt() == field && it.value.size == size }?.value

        val walkiePttBytes = lastField(FIELD_WALKIE_PTT, WalkiePttPayload.WIRE_SIZE)
        val walkiePttSignature = lastField(FIELD_WALKIE_PTT_SIGNATURE, 64)
        val walkiePtt = if (walkiePttBytes != null && walkiePttSignature != null) {
            WalkiePttPayload.decode(walkiePttBytes)?.takeIf { decoded ->
                verify(
                    walkiePttSignature,
                    walkiePttSigningContent(
                        envelope.groupID,
                        envelope.epoch,
                        messageID,
                        timestampMs,
                        walkiePttBytes
                    ),
                    senderSigningKey
                ) && run {
                    // The local name, without any directories, is what names the burst from here on.
                    val contentBurstID = RemoteMediaReference.parse(content)?.let { ref ->
                        LiveVoiceManager.burstIDFromVoiceFileName(ref.localFileName)
                    }
                    contentBurstID == null || contentBurstID == decoded.burstIDHex
                }
            }
        } else {
            null
        }
        return walkiePtt to true
    }

    private fun timestampData(timestampMs: Long): ByteArray =
        ByteBuffer.allocate(8).putLong(timestampMs).array()

    /** Binds the readable header, so ciphertext cannot be replayed in another group or epoch. */
    private fun additionalData(groupID: ByteArray, epoch: Long): ByteArray =
        ByteBuffer.allocate(groupID.size + 4).put(groupID).putInt(epoch.toInt()).array()

    private fun crypt(
        encrypt: Boolean,
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        input: ByteArray
    ): ByteArray {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(
            if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE,
            SecretKeySpec(key, "ChaCha20"),
            IvParameterSpec(nonce)
        )
        cipher.updateAAD(aad)
        return cipher.doFinal(input)
    }

    private fun mapError(error: CoreGroupCryptoException): GroupCryptoException = when (error) {
        is CoreGroupCryptoException.MalformedPayload -> GroupCryptoException.MalformedPayload()
        is CoreGroupCryptoException.SigningFailed -> GroupCryptoException.SigningFailed()
        is CoreGroupCryptoException.SealFailed -> GroupCryptoException.SealFailed()
        is CoreGroupCryptoException.DecryptionFailed -> GroupCryptoException.DecryptionFailed()
        is CoreGroupCryptoException.BadSenderSignature -> GroupCryptoException.BadSenderSignature()
    }
}

/** Decodes exactly 32 bytes of hex, or returns null. */
fun fixedHex(hex: String?): ByteArray? {
    if (hex == null || hex.length != 64) return null
    return hex.dataFromHexString()?.takeIf { it.size == 32 }
}
