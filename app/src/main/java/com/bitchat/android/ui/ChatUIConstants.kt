package com.bitchat.android.ui

import com.bitchat.core.nicknameTruncateUtf16Units

/**
 * UI constants/utilities for nickname rendering.
 *
 * Grapheme-safe UTF-16 truncation is delegated to `bitchat-core`.
 */
fun truncateNickname(
    name: String,
    maxLen: Int = com.bitchat.android.util.AppConstants.UI.MAX_NICKNAME_LENGTH
): String = nicknameTruncateUtf16Units(name, maxLen.coerceAtLeast(0).toUInt())
