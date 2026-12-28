package com.bitchat.android.groups

import com.bitchat.core.GroupStatePayload as CoreGroupStatePayload
import com.bitchat.core.groupDecodeState
import com.bitchat.core.groupEncodeState
import com.bitchat.core.groupStateSigningPreimages
import com.bitchat.core.groupVerifyState

/**
 * Admin-signed snapshot of a group: key, epoch, roster, admins and Nostr routes.
 * Encoded, decoded, and verified via `bitchat-core` (including iOS legacy v1/v2 signature interop).
 */
class GroupStatePayload private constructor(
    val group: BitchatGroup,
    val key: ByteArray,
    /** The admin who signed this state. */
    val signerFingerprint: String,
    private val iosLegacySignature: ByteArray?,
    private val signature: ByteArray
) {
    private fun toCore(): CoreGroupStatePayload = CoreGroupStatePayload(
        group = group.toCore(),
        key = key,
        signerFingerprint = signerFingerprint,
        iosLegacySignature = iosLegacySignature,
        signature = signature
    )

    fun encode(): ByteArray? = groupEncodeState(toCore())

    /**
     * Verifies that an admin signed this exact state.
     *
     * For a group that is already stored, pass it as [existing]. The signer must then be an admin
     * of the stored group and use the signing key stored for them, so a state cannot grant its own
     * author any authority.
     */
    fun verify(existing: BitchatGroup?): Boolean =
        groupVerifyState(toCore(), existing?.toCore())

    companion object {
        fun makeSigned(
            group: BitchatGroup,
            key: ByteArray,
            signerFingerprint: String,
            sign: (ByteArray) -> ByteArray?
        ): GroupStatePayload? {
            val preimages = groupStateSigningPreimages(group.toCore(), key, signerFingerprint)
                ?: return null
            val signature = sign(preimages.signatureV3Preimage)?.takeIf { it.size == 64 }
                ?: return null
            val legacy = sign(preimages.legacyPreimage)?.takeIf { it.size == 64 }
                ?: return null
            return GroupStatePayload(group, key, signerFingerprint, legacy, signature)
        }

        fun decode(data: ByteArray): GroupStatePayload? =
            groupDecodeState(data)?.let { core ->
                GroupStatePayload(
                    group = BitchatGroup.fromCore(core.group),
                    key = core.key,
                    signerFingerprint = core.signerFingerprint,
                    iosLegacySignature = core.iosLegacySignature,
                    signature = core.signature
                )
            }
    }
}
