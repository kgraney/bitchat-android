package com.bitchat.android.spam

import com.bitchat.core.spamCountLinks

/** Counts links via `bitchat-core` for exact iOS/Android parity. */
internal object LinkCounter {
    fun count(text: String): Int = spamCountLinks(text).toInt()
}
