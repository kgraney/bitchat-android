package com.bitchat.android.ui

import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.sp
import com.bitchat.core.uiCountOnlyEmoji

/** Longer rows of emoji read as text and stay at its size. */
private const val MAX_LARGE_EMOJI = 6

/** The size for a message of nothing but a few emoji, or null for any other text. */
internal fun emojiOnlySize(text: String): TextUnit? = when (countOnlyEmoji(text)) {
    0 -> null
    1 -> 48.sp
    2, 3 -> 40.sp
    in 4..MAX_LARGE_EMOJI -> 32.sp
    else -> null
}

/** How many emoji [text] consists of, or 0 when it holds anything else. Delegated to `bitchat-core`. */
internal fun countOnlyEmoji(text: String): Int = uiCountOnlyEmoji(text).toInt()
