package com.bitchat.android.model

import com.bitchat.core.isStablePrivateMediaId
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
 * Names for photos and voice notes as they are sent, matching iOS `OutgoingMediaFilename`.
 *
 * The time is in UTC so a name never reveals the sender's time zone, and the UUID makes the
 * name, and so the private media ID, unique.
 */
object OutgoingMediaFileName {
    fun image(nowMs: Long = System.currentTimeMillis(), uuid: UUID = UUID.randomUUID()): String =
        "img_${utcStamp(nowMs)}_${uuid.toString().uppercase(Locale.ROOT)}.jpg"

    fun voiceNote(nowMs: Long = System.currentTimeMillis(), uuid: UUID = UUID.randomUUID()): String =
        "voice_${utcStamp(nowMs)}_${uuid.toString().uppercase(Locale.ROOT)}.m4a"

    private fun utcStamp(nowMs: Long): String {
        val calendar = java.util.Calendar.getInstance(java.util.TimeZone.getTimeZone("UTC"), Locale.ROOT)
            .apply { timeInMillis = nowMs }
        return String.format(
            Locale.ROOT,
            "%04d%02d%02d_%02d%02d%02d",
            calendar.get(java.util.Calendar.YEAR),
            calendar.get(java.util.Calendar.MONTH) + 1,
            calendar.get(java.util.Calendar.DAY_OF_MONTH),
            calendar.get(java.util.Calendar.HOUR_OF_DAY),
            calendar.get(java.util.Calendar.MINUTE),
            calendar.get(java.util.Calendar.SECOND)
        )
    }
}
