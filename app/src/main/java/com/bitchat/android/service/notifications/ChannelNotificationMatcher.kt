package com.bitchat.android.service.notifications

import com.bitchat.core.ChannelAttentionFfi
import com.bitchat.core.richTextClassifyChannelAttention

/**
 * Classifies whether an incoming public mesh or geohash message warrants alerting the current user
 * because it directly replies to one of their messages or mentions them by `@nickname`.
 */
internal enum class ChannelAttention {
    NONE,
    MENTION,
    REPLY
}

internal object ChannelNotificationMatcher {
    fun classify(
        content: String,
        myNickname: String,
        myPubkeySuffix: String? = null
    ): ChannelAttention = when (
        richTextClassifyChannelAttention(
            content = content,
            myNickname = myNickname,
            myPubkeySuffix = myPubkeySuffix
        )
    ) {
        ChannelAttentionFfi.NONE -> ChannelAttention.NONE
        ChannelAttentionFfi.MENTION -> ChannelAttention.MENTION
        ChannelAttentionFfi.REPLY -> ChannelAttention.REPLY
    }
}
