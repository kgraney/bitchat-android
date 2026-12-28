package com.bitchat.android.groups

import com.bitchat.core.GroupKeySyncRequest as CoreGroupKeySyncRequest
import com.bitchat.core.groupDecodeKeySyncRequest
import com.bitchat.core.groupEncodeKeySyncRequest
import com.bitchat.core.groupKeySyncSigningContent
import com.bitchat.core.groupVerifyKeySyncRequest

/**
 * Member-signed request for the current group state, sent to an admin after seeing a message the
 * member cannot open. Delegated to `bitchat-core`.
 */
class GroupKeySyncRequest private constructor(
    val groupID: ByteArray,
    val currentEpoch: Long,
    val observedEpoch: Long,
    val requesterFingerprint: String,
    val timestampMs: Long,
    private val signature: ByteArray
) {
    private fun toCore(): CoreGroupKeySyncRequest = CoreGroupKeySyncRequest(
        groupId = groupID,
        currentEpoch = currentEpoch.toUInt(),
        observedEpoch = observedEpoch.toUInt(),
        requesterFingerprint = requesterFingerprint,
        timestampMs = timestampMs,
        signature = signature
    )

    fun encode(): ByteArray = requireNotNull(groupEncodeKeySyncRequest(toCore()))

    fun verify(signingKey: ByteArray): Boolean =
        groupVerifyKeySyncRequest(toCore(), signingKey)

    companion object {
        fun makeSigned(
            groupID: ByteArray,
            currentEpoch: Long,
            observedEpoch: Long,
            requesterFingerprint: String,
            timestampMs: Long,
            sign: (ByteArray) -> ByteArray?
        ): GroupKeySyncRequest? {
            val content = groupKeySyncSigningContent(
                groupId = groupID,
                currentEpoch = currentEpoch.toUInt(),
                observedEpoch = observedEpoch.toUInt(),
                requesterFingerprint = requesterFingerprint,
                timestampMs = timestampMs
            ) ?: return null
            val signature = sign(content)?.takeIf { it.size == 64 } ?: return null
            return GroupKeySyncRequest(
                groupID, currentEpoch, observedEpoch, requesterFingerprint, timestampMs, signature
            )
        }

        fun decode(data: ByteArray): GroupKeySyncRequest? =
            groupDecodeKeySyncRequest(data)?.let { core ->
                GroupKeySyncRequest(
                    groupID = core.groupId,
                    currentEpoch = core.currentEpoch.toLong(),
                    observedEpoch = core.observedEpoch.toLong(),
                    requesterFingerprint = core.requesterFingerprint,
                    timestampMs = core.timestampMs,
                    signature = core.signature
                )
            }
    }
}
