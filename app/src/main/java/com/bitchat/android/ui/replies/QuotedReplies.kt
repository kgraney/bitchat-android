package com.bitchat.android.ui.replies

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.res.stringResource
import com.bitchat.android.R
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.ParsedReply
import com.bitchat.android.model.ReplyTarget
import com.bitchat.android.model.toCoreTimelineRef
import com.bitchat.core.ReplyPreviewLabelsFfi
import com.bitchat.core.interactionBuildReplyTarget
import com.bitchat.core.interactionCanReply
import com.bitchat.core.interactionFindQuotedMessageId
import com.bitchat.core.interactionReplyPreview

/**
 * What a quote says in place of a message that is not text. iOS writes these in the sender's
 * language, so a quote of a photo from another language may not match ours.
 */
data class ReplyPreviewLabels(val photo: String, val voice: String, val file: String) {
    internal fun toCore(): ReplyPreviewLabelsFfi =
        ReplyPreviewLabelsFfi(photo = photo, voice = voice, file = file)

    companion object {
        /** The labels an English-language iPhone sends. */
        val ENGLISH = ReplyPreviewLabels(photo = "Photo", voice = "Voice message", file = "File")
    }
}

@Composable
fun rememberReplyPreviewLabels(): ReplyPreviewLabels {
    val photo = stringResource(R.string.reply_preview_photo)
    val voice = stringResource(R.string.reply_preview_voice)
    val file = stringResource(R.string.reply_preview_file)
    return remember(photo, voice, file) { ReplyPreviewLabels(photo, voice, file) }
}

/** Replying to messages and finding the message a reply quotes, backed by `bitchat-core`. */
object QuotedReplies {
    /** iOS says this instead of quoting an ecash token, which would hand it to everyone again. */
    internal const val CASHU_PREVIEW = "Cashu ecash"

    /** The quote for a reply to [message], or null when it cannot be replied to. */
    fun target(message: BitchatMessage, labels: ReplyPreviewLabels): ReplyTarget? =
        interactionBuildReplyTarget(message.toCoreTimelineRef(), labels.toCore())?.let {
            ReplyTarget(messageID = it.messageId, sender = it.sender, snippet = it.snippet)
        }

    /** People's messages can be replied to; system lines and reactions cannot. */
    fun canReply(message: BitchatMessage): Boolean =
        interactionCanReply(message.toCoreTimelineRef())

    /** One line describing [message], as iOS `formattedPreview` describes it to a quote. */
    fun preview(message: BitchatMessage, labels: ReplyPreviewLabels): String =
        interactionReplyPreview(message.toCoreTimelineRef(), labels.toCore())

    /**
     * The message [reply] quotes, searching [messages] (oldest first) backwards from the reply, as
     * iOS does: the newest earlier message from the quoted sender whose text holds the snippet.
     */
    fun findQuoted(
        messages: List<BitchatMessage>,
        reply: BitchatMessage,
        quote: ParsedReply,
        labels: ReplyPreviewLabels
    ): BitchatMessage? {
        val targetId = interactionFindQuotedMessageId(
            messages = messages.map { it.toCoreTimelineRef() },
            replyMessageId = reply.id,
            quotedSender = quote.quotedSender,
            quotedSnippet = quote.quotedSnippet,
            labels = labels.toCore()
        ) ?: return null
        return messages.lastOrNull { it.id == targetId }
    }
}
