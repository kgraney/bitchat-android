package com.bitchat.android.ui

import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.BitchatMessageType
import com.bitchat.core.interactionExtractActionLine

/**
 * The narration in an IRC-style action such as `* alice gives bob a warm hug 🫂 *`, which `/hug`,
 * `/slap`, and iOS `/wave` send as an ordinary message; null for any other message.
 *
 * Parsing, emoji template normalization, and Unicode anti-spoofing validation are delegated to
 * `bitchat-core`.
 */
internal fun actionLineOf(message: BitchatMessage): String? = interactionExtractActionLine(
    content = message.content,
    sender = message.sender,
    isPrivate = message.isPrivate,
    isText = message.type == BitchatMessageType.Message,
    isAppNotice = message.isAppNotice
)
