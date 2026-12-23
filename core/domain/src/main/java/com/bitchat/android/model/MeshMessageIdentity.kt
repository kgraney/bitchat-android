package com.bitchat.android.model

import com.bitchat.core.meshMessageStableId

/**
 * Content-derived identity for public mesh messages.
 *
 * The mesh wire carries no message ID for public broadcasts, so every device recomputes the same
 * one from the signed wire fields via `bitchat-core`.
 */
object MeshMessageIdentity {
    fun stableID(senderIDHex: String, timestampMs: Long, content: String): String =
        meshMessageStableId(senderIDHex, timestampMs.toULong(), content)
}
