package com.bitchat.android.model

import com.bitchat.core.encodeReply as coreEncodeReply
import com.bitchat.core.encodeReplyBounded as coreEncodeReplyBounded
import com.bitchat.core.parseReply as coreParseReply
import com.bitchat.core.replyBodyOf as coreReplyBodyOf
import com.bitchat.core.replyMatchesSnippet as coreReplyMatchesSnippet
import com.bitchat.core.replySingleLine as coreReplySingleLine
import com.bitchat.core.replySnippet as coreReplySnippet

/** The message a reply quotes: who wrote it and a one-line preview of what they said. */
data class ReplyTarget(val messageID: String, val sender: String, val snippet: String)

/** A received reply, split into the quote it carries and what its author wrote. */
data class ParsedReply(val quotedSender: String, val quotedSnippet: String, val body: String)

/**
 * Wire format for quoted replies, delegated to `bitchat-core` for exact iOS/Android parity.
 */
object MessageReplyCodec {
    /** Longest snippet, counted as Swift counts characters. */
    const val MAX_SNIPPET_LENGTH = 80

    fun encode(target: ReplyTarget, body: String): String =
        coreEncodeReply(target.sender, target.snippet, body)

    fun encode(target: ReplyTarget, body: String, maxUtf8Bytes: Int): String =
        coreEncodeReplyBounded(target.sender, target.snippet, body, maxUtf8Bytes.coerceAtLeast(0).toUInt())

    fun parse(content: String): ParsedReply? =
        coreParseReply(content)?.let { ParsedReply(it.quotedSender, it.quotedSnippet, it.body) }

    /** What the author of [content] wrote, without the quote of a reply. */
    fun bodyOf(content: String): String = coreReplyBodyOf(content)

    /** A one-line snippet of [preview] capped at [MAX_SNIPPET_LENGTH] grapheme clusters. */
    fun snippet(preview: String): String = coreReplySnippet(preview)

    /** Whether a quoted [snippet] matches [preview] or [rawBody], ignoring trailing ellipsis and case. */
    fun matchesSnippet(snippet: String, preview: String, rawBody: String?): Boolean =
        coreReplyMatchesSnippet(snippet, preview, rawBody)

    /** Collapses line breaks to spaces and trims whitespace/newlines. */
    fun singleLine(text: String): String = coreReplySingleLine(text)
}
