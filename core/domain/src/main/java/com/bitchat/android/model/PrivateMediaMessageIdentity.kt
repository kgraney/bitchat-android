package com.bitchat.android.model

import com.bitchat.core.isStablePrivateMediaId
import com.bitchat.core.mediaOutgoingImageFilename
import com.bitchat.core.mediaOutgoingVoiceFilename
import com.bitchat.core.privateMediaStableId
import java.util.Locale
import java.util.UUID

/**
 * The ID both ends give a private photo or voice note, so reactions and receipts can name it.
 *
 * Computed via `bitchat-core` to match iOS `PrivateMediaMessageIdentity` byte for byte.
 */
object PrivateMediaMessageIdentity {
    fun isStableID(candidate: String): Boolean = isStablePrivateMediaId(candidate)

    /** Peer IDs are the 16-hex mesh IDs of the sender and the recipient. */
    fun stableID(senderPeerID: String, recipientPeerID: String, fileName: String?): String? {
        if (fileName.isNullOrEmpty()) return null
        return privateMediaStableId(senderPeerID, recipientPeerID, fileName)
    }
}

/**
 * Names for photos and voice notes as they are sent, computed via `bitchat-core` to match iOS
 * `OutgoingMediaFilename`.
 *
 * The time is in UTC so a name never reveals the sender's time zone, and the UUID makes the
 * name, and so the private media ID, unique.
 */
object OutgoingMediaFileName {
    fun image(nowMs: Long = System.currentTimeMillis(), uuid: UUID = UUID.randomUUID()): String =
        mediaOutgoingImageFilename(
            Math.floorDiv(nowMs, 1000L),
            uuid.toString().uppercase(Locale.ROOT)
        )

    fun voiceNote(nowMs: Long = System.currentTimeMillis(), uuid: UUID = UUID.randomUUID()): String =
        mediaOutgoingVoiceFilename(
            Math.floorDiv(nowMs, 1000L),
            uuid.toString().uppercase(Locale.ROOT)
        )
}
