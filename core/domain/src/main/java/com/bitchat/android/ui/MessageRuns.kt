package com.bitchat.android.ui

import com.bitchat.android.model.BitchatMessage
import com.bitchat.core.uiIsMessageRunContinuation

/**
 * What makes several messages one run: the same sender, in the same conversation, close in time.
 * The name stands only above the first message of a run.
 */
object MessageRuns {

    /**
     * Messages further apart than this always start a new run, even from the same sender:
     * a reply an hour later is a new thought, not a continuation.
     */
    const val WINDOW_MS: Long = 5 * 60 * 1000L

    /**
     * Whether [current] goes on with the run of [previous], the message right before it in time.
     * Delegated to `bitchat-core`.
     */
    fun isContinuation(previous: BitchatMessage?, current: BitchatMessage): Boolean {
        if (previous == null) return false
        return uiIsMessageRunContinuation(
            prevIsAppNotice = previous.isAppNotice,
            prevIsPrivate = previous.isPrivate,
            prevChannel = previous.channel,
            prevSenderPeerId = previous.senderPeerID,
            prevSender = previous.sender,
            prevTimestampMs = previous.timestamp.time,
            curIsAppNotice = current.isAppNotice,
            curIsPrivate = current.isPrivate,
            curChannel = current.channel,
            curSenderPeerId = current.senderPeerID,
            curSender = current.sender,
            curTimestampMs = current.timestamp.time
        )
    }
}
