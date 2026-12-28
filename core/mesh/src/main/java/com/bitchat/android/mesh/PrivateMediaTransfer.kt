package com.bitchat.android.mesh

import com.bitchat.android.model.BitchatFilePacket
import com.bitchat.android.model.NoisePayload
import com.bitchat.android.model.NoisePayloadType
import com.bitchat.android.noise.AuthenticatedNoiseSession
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.util.toHexString
import com.bitchat.core.PrivateMediaSendDecision
import com.bitchat.core.PrivateMediaTransferPlan
import com.bitchat.core.PrivateMediaWireMode as CorePrivateMediaWireMode
import com.bitchat.core.protocolPlanPrivateMediaTransfer
import com.bitchat.core.protocolPrivateMediaFragmentsWithinLimit
import com.bitchat.core.protocolPrivateMediaMessageIdForMode
import com.bitchat.core.protocolPrivateMediaPacketType
import com.bitchat.core.protocolPrivateMediaPacketVersion
import com.bitchat.core.protocolPrivateMediaPayloadUpperBound
import java.util.concurrent.atomic.AtomicBoolean

enum class PrivateMediaWireMode {
    ENCRYPTED_NOISE_0X20,
    SIGNED_DIRECTED_RAW_0X22;

    internal fun toCore(): CorePrivateMediaWireMode = when (this) {
        ENCRYPTED_NOISE_0X20 -> CorePrivateMediaWireMode.ENCRYPTED_NOISE0X20
        SIGNED_DIRECTED_RAW_0X22 -> CorePrivateMediaWireMode.SIGNED_DIRECTED_RAW0X22
    }

    companion object {
        internal fun fromCore(mode: CorePrivateMediaWireMode): PrivateMediaWireMode = when (mode) {
            CorePrivateMediaWireMode.ENCRYPTED_NOISE0X20 -> ENCRYPTED_NOISE_0X20
            CorePrivateMediaWireMode.SIGNED_DIRECTED_RAW0X22 -> SIGNED_DIRECTED_RAW_0X22
        }
    }
}

class PreparedPrivateMediaTransfer constructor(
    val transferId: String,
    val wireMode: PrivateMediaWireMode,
    /** The ID both ends know this file by, or null when it has none; see [privateMediaMessageID]. */
    val messageID: String?,
    private val commitAction: () -> Boolean
) {
    private val committed = AtomicBoolean(false)

    /** A prepared transfer is single-use, including after a failed commit. */
    fun commit(): Boolean {
        if (!committed.compareAndSet(false, true)) return false
        return commitAction()
    }
}

/** Why a private file was not sent, as far as the sender can do something about it. */
enum class PrivateMediaRejection {
    /** Too big for the mesh. */
    TOO_LARGE,

    /** This contact's app could receive encrypted files before, and does not say so now. */
    NOT_ENCRYPTABLE,
    OTHER
}

sealed interface PrivateMediaPreparation {
    data class Ready(val transfer: PreparedPrivateMediaTransfer) : PrivateMediaPreparation
    data class RequiresLegacyConsent(val warning: String) : PrivateMediaPreparation
    data object NeedsHandshake : PrivateMediaPreparation
    data object AwaitingPeerState : PrivateMediaPreparation
    data class Rejected(
        val reason: String,
        val cause: PrivateMediaRejection = PrivateMediaRejection.OTHER
    ) : PrivateMediaPreparation
}

data class BuiltPrivateMediaTransfer(
    val packet: BitchatPacket,
    val fragments: List<BitchatPacket>,
    val wireMode: PrivateMediaWireMode,
    val messageID: String?
)

/**
 * The message ID both ends give a private file, or null when each end must invent its own.
 *
 * Delegated to shared `bitchat-core`: only Noise-encrypted `0x20` photos and voice notes carry
 * a shared stable ID; raw directed `0x22` transfers return null.
 */
internal fun privateMediaMessageID(
    wireMode: PrivateMediaWireMode,
    senderPeerID: String,
    recipientPeerID: String,
    fileName: String
): String? = protocolPrivateMediaMessageIdForMode(
    wireMode.toCore(),
    senderPeerID,
    recipientPeerID,
    fileName
)

sealed interface PrivateMediaBuildOutcome {
    data class Ready(val built: BuiltPrivateMediaTransfer) : PrivateMediaBuildOutcome
    data class RequiresLegacyConsent(val warning: String) : PrivateMediaBuildOutcome
    data object NeedsHandshake : PrivateMediaBuildOutcome
    data object AwaitingPeerState : PrivateMediaBuildOutcome
    data class Rejected(
        val reason: String,
        val cause: PrivateMediaRejection = PrivateMediaRejection.OTHER
    ) : PrivateMediaBuildOutcome
}

sealed interface PrivateMediaEncryptionResult {
    data class Success(val ciphertext: ByteArray) : PrivateMediaEncryptionResult
    data object GenerationChanged : PrivateMediaEncryptionResult
    data object Failed : PrivateMediaEncryptionResult
}

/**
 * Builds, routes, signs, and fragments exactly once before UI local echo.
 *
 * Payload size upper bounds, HSTS/legacy-consent wire mode planning, outer packet version/type,
 * shared stable IDs, and fragment count bounds delegate to `bitchat-core`.
 */
class PrivateMediaTransferPreparer(
    private val senderID: ByteArray,
    private val ttl: UByte,
    private val policyProvider: (String) -> PrivateMediaPolicyDecision,
    private val encrypt: (
        ByteArray,
        String,
        AuthenticatedNoiseSession
    ) -> PrivateMediaEncryptionResult,
    private val finalizeRoutedAndSigned: (BitchatPacket) -> BitchatPacket?,
    private val fragment: (BitchatPacket, Int) -> List<BitchatPacket>,
    private val now: () -> ULong = { System.currentTimeMillis().toULong() }
) {
    fun prepare(
        recipientPeerID: String,
        recipientID: ByteArray,
        file: BitchatFilePacket,
        allowLegacyFallback: Boolean
    ): PrivateMediaBuildOutcome = prepare(
        recipientPeerID,
        recipientID,
        file,
        allowLegacyFallback,
        generationRetriesRemaining = 1
    )

    private fun prepare(
        recipientPeerID: String,
        recipientID: ByteArray,
        file: BitchatFilePacket,
        allowLegacyFallback: Boolean,
        generationRetriesRemaining: Int
    ): PrivateMediaBuildOutcome {
        val maxPrivateFragments =
            com.bitchat.android.util.AppConstants.Fragmentation.MAX_FRAGMENTS_PER_ID
        val maxFragmentSize =
            com.bitchat.android.util.AppConstants.Fragmentation.MAX_FRAGMENT_SIZE
        val absolutePayloadUpperBound = protocolPrivateMediaPayloadUpperBound(
            maxPrivateFragments.toUInt(),
            maxFragmentSize.toUInt()
        )
        // Reject impossible content sizes before invoking policyProvider, TLV encoding,
        // encryption, signing, or packet serialization.
        if (file.content.size.toULong() > absolutePayloadUpperBound) {
            return PrivateMediaBuildOutcome.Rejected(
                "File exceeds the private-media v1 limit of 256 final mesh fragments",
                PrivateMediaRejection.TOO_LARGE
            )
        }

        val policy = policyProvider(recipientPeerID)
        val coreDecision = when (policy) {
            is PrivateMediaPolicyDecision.Encrypted -> PrivateMediaSendDecision.ENCRYPTED
            PrivateMediaPolicyDecision.RequiresLegacyConsent ->
                PrivateMediaSendDecision.REQUIRES_LEGACY_CONSENT
            PrivateMediaPolicyDecision.NeedsHandshake ->
                PrivateMediaSendDecision.NEEDS_HANDSHAKE
            PrivateMediaPolicyDecision.AwaitingPeerState ->
                PrivateMediaSendDecision.AWAITING_PEER_STATE
            is PrivateMediaPolicyDecision.Blocked ->
                PrivateMediaSendDecision.BLOCKED_PINNED_UNSUPPORTED
        }

        val coreMode = when (
            val plan = protocolPlanPrivateMediaTransfer(
                contentLen = file.content.size.toULong(),
                maxFragments = maxPrivateFragments.toUInt(),
                maxFragmentSize = maxFragmentSize.toUInt(),
                policy = coreDecision,
                allowLegacyFallback = allowLegacyFallback
            )
        ) {
            is PrivateMediaTransferPlan.UseWireMode -> plan.mode
            PrivateMediaTransferPlan.RequiresLegacyConsent ->
                return PrivateMediaBuildOutcome.RequiresLegacyConsent(
                    "This older client cannot receive encrypted private media. " +
                        "Sending this one file will expose its contents to mesh relays, " +
                        "although the directed packet will still be signed."
                )
            PrivateMediaTransferPlan.NeedsHandshake ->
                return PrivateMediaBuildOutcome.NeedsHandshake
            PrivateMediaTransferPlan.AwaitingPeerState ->
                return PrivateMediaBuildOutcome.AwaitingPeerState
            PrivateMediaTransferPlan.RejectedPayloadTooLarge ->
                return PrivateMediaBuildOutcome.Rejected(
                    "File exceeds the private-media v1 limit of 256 final mesh fragments",
                    PrivateMediaRejection.TOO_LARGE
                )
            PrivateMediaTransferPlan.RejectedBlockedPinnedUnsupported,
            PrivateMediaTransferPlan.RejectedBlockedPinnedTimedOut ->
                return PrivateMediaBuildOutcome.Rejected(
                    (policy as? PrivateMediaPolicyDecision.Blocked)?.reason
                        ?: "Encrypted private media is pinned for this peer; send blocked",
                    PrivateMediaRejection.NOT_ENCRYPTABLE
                )
        }
        val mode = PrivateMediaWireMode.fromCore(coreMode)

        val filePayload = file.encode()
            ?: return PrivateMediaBuildOutcome.Rejected("Failed to encode private media")

        val outerPayload = when (mode) {
            PrivateMediaWireMode.ENCRYPTED_NOISE_0X20 -> {
                val plaintext = NoisePayload(NoisePayloadType.FILE_TRANSFER, filePayload).encode()
                val encryption = try {
                    encrypt(
                        plaintext,
                        recipientPeerID,
                        (policy as PrivateMediaPolicyDecision.Encrypted).authenticatedSession
                    )
                } catch (_: Exception) {
                    PrivateMediaEncryptionResult.Failed
                }
                when (encryption) {
                    is PrivateMediaEncryptionResult.Success -> encryption.ciphertext
                    PrivateMediaEncryptionResult.GenerationChanged -> {
                        if (generationRetriesRemaining > 0) {
                            return prepare(
                                recipientPeerID,
                                recipientID,
                                file,
                                allowLegacyFallback,
                                generationRetriesRemaining - 1
                            )
                        }
                        return PrivateMediaBuildOutcome.AwaitingPeerState
                    }
                    PrivateMediaEncryptionResult.Failed ->
                        return PrivateMediaBuildOutcome.Rejected(
                            "The authenticated Noise session could not encrypt this file"
                        )
                }
            }
            PrivateMediaWireMode.SIGNED_DIRECTED_RAW_0X22 -> filePayload
        }

        val packet = BitchatPacket(
            version = protocolPrivateMediaPacketVersion(coreMode, outerPayload.size.toULong()),
            type = protocolPrivateMediaPacketType(coreMode),
            senderID = senderID.copyOf(),
            recipientID = recipientID.copyOf(),
            timestamp = now(),
            payload = outerPayload,
            signature = null,
            ttl = ttl
        )

        val finalized = finalizeRoutedAndSigned(packet)
            ?: return PrivateMediaBuildOutcome.Rejected(
                if (mode == PrivateMediaWireMode.SIGNED_DIRECTED_RAW_0X22) {
                    "Could not sign the legacy private-media packet; nothing was sent"
                } else {
                    "Could not sign the encrypted private-media packet; nothing was sent"
                }
            )
        if (finalized.signature?.size != 64) {
            return PrivateMediaBuildOutcome.Rejected(
                "Could not produce a valid Ed25519 private-media signature; nothing was sent"
            )
        }

        val fragments = fragment(finalized, maxPrivateFragments)
        if (!protocolPrivateMediaFragmentsWithinLimit(
                fragments.size.toUInt(),
                maxPrivateFragments.toUInt()
            )
        ) {
            return PrivateMediaBuildOutcome.Rejected(
                "File exceeds the private-media v1 limit of 256 final mesh fragments",
                PrivateMediaRejection.TOO_LARGE
            )
        }

        return PrivateMediaBuildOutcome.Ready(
            BuiltPrivateMediaTransfer(
                packet = finalized,
                fragments = fragments,
                wireMode = mode,
                messageID = privateMediaMessageID(
                    wireMode = mode,
                    senderPeerID = senderID.toHexString(),
                    recipientPeerID = recipientID.toHexString(),
                    fileName = file.fileName
                )
            )
        )
    }
}
