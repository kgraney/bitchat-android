package com.bitchat.android.ui.replies

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.res.stringResource
import com.bitchat.android.R
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.BitchatMessageType
import com.bitchat.android.model.MessageReplyCodec
import com.bitchat.android.model.ParsedReply
import com.bitchat.android.model.ReplyTarget
import com.bitchat.android.model.toCoreTimelineRef
import com.bitchat.core.ReplyPreviewLabelsFfi
import com.bitchat.core.interactionBuildReplyTarget
import com.bitchat.core.interactionCanReply
import com.bitchat.core.interactionFindQuotedMessageId
import com.bitchat.core.interactionReplyPreview
import java.text.Normalizer

/**
 * What a quote says in place of a message that is not text. iOS writes these in the sender's
 * language, so a quote of a photo from another language may not match ours.
 */
data class ReplyPreviewLabels(
    val photo: String,
    val voice: String,
    val video: String,
    val file: String
) {
    internal fun toCore(): ReplyPreviewLabelsFfi =
        ReplyPreviewLabelsFfi(photo = photo, voice = voice, file = file)

    companion object {
        /** The labels an English-language iPhone sends, and ours for a video, which iOS has no word for. */
        val ENGLISH = ReplyPreviewLabels(
            photo = "Photo", voice = "Voice message", video = "Video", file = "File"
        )
    }
}

@Composable
fun rememberReplyPreviewLabels(): ReplyPreviewLabels {
    val photo = stringResource(R.string.reply_preview_photo)
    val voice = stringResource(R.string.reply_preview_voice)
    val video = stringResource(R.string.reply_preview_video)
    val file = stringResource(R.string.reply_preview_file)
    return remember(photo, voice, video, file) { ReplyPreviewLabels(photo, voice, video, file) }
}

/** Replying to messages and finding the message a reply quotes, backed by `bitchat-core`. */
object QuotedReplies {
    /** iOS says this instead of quoting an ecash token, which would hand it to everyone again. */
    internal const val CASHU_PREVIEW = "Cashu ecash"

    /** The quote for a reply to [message], or null when it cannot be replied to. */
    fun target(message: BitchatMessage, labels: ReplyPreviewLabels): ReplyTarget? {
        if (message.isAppNotice) return null
        if (message.type == BitchatMessageType.Video) {
            if (!canReply(message)) return null
            val snippet = MessageReplyCodec.snippet(labels.video)
            return if (snippet.isEmpty()) null else ReplyTarget(message.id, message.sender, snippet)
        }
        return interactionBuildReplyTarget(message.toCoreTimelineRef(), labels.toCore())?.let {
            ReplyTarget(messageID = it.messageId, sender = message.sender, snippet = it.snippet)
        }
    }

    /** People's messages can be replied to; app notices and reactions cannot. */
    fun canReply(message: BitchatMessage): Boolean =
        !message.isAppNotice && interactionCanReply(message.toCoreTimelineRef())

    /** One line describing [message], as iOS `formattedPreview` describes it to a quote. */
    fun preview(message: BitchatMessage, labels: ReplyPreviewLabels): String =
        if (message.type == BitchatMessageType.Video) labels.video
        else interactionReplyPreview(message.toCoreTimelineRef(), labels.toCore())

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
        val searchEnd = messages.indexOfLast { it.id == reply.id }.takeIf { it >= 0 } ?: messages.size
        val hasVideoCandidate = (0 until searchEnd).any { messages[it].type == BitchatMessageType.Video }
        if (!hasVideoCandidate) {
            val targetId = interactionFindQuotedMessageId(
                messages = messages.map { it.toCoreTimelineRef() },
                replyMessageId = reply.id,
                quotedSender = quote.quotedSender,
                quotedSnippet = quote.quotedSnippet,
                labels = labels.toCore()
            ) ?: return null
            return messages.lastOrNull { it.id == targetId }
        }

        // Exclude Video messages from core lookup until InteractionMessageKindFfi supports VIDEO,
        // so videos are never misclassified as generic files.
        val coreTargetId = interactionFindQuotedMessageId(
            messages = messages
                .filter { it.type != BitchatMessageType.Video || it.id == reply.id }
                .map { it.toCoreTimelineRef() },
            replyMessageId = reply.id,
            quotedSender = quote.quotedSender,
            quotedSnippet = quote.quotedSnippet,
            labels = labels.toCore()
        )
        val coreIdx = if (coreTargetId != null) {
            (searchEnd - 1 downTo 0).firstOrNull {
                messages[it].id == coreTargetId && messages[it].type != BitchatMessageType.Video
            } ?: -1
        } else {
            -1
        }

        val normalizedQuotedSender = Normalizer.normalize(quote.quotedSender, Normalizer.Form.NFC)
        val matchesVideoSnippet = MessageReplyCodec.matchesSnippet(quote.quotedSnippet, labels.video, null) ||
            (labels != ReplyPreviewLabels.ENGLISH &&
                MessageReplyCodec.matchesSnippet(quote.quotedSnippet, ReplyPreviewLabels.ENGLISH.video, null))
        if (matchesVideoSnippet) {
            for (index in (searchEnd - 1) downTo (coreIdx + 1).coerceAtLeast(0)) {
                val candidate = messages[index]
                if (candidate.type != BitchatMessageType.Video || !canReply(candidate)) continue
                val candidateSender = Normalizer.normalize(candidate.sender, Normalizer.Form.NFC)
                if (candidateSender.equals(normalizedQuotedSender, ignoreCase = true)) {
                    return candidate
                }
            }
        }
        return if (coreIdx >= 0) messages[coreIdx] else null
    }
}
