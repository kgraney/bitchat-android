package com.bitchat.android.service.notifications

import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.BitchatMessageType
import com.bitchat.android.model.MessageReactionCodec
import com.bitchat.android.model.MessageReplyCodec
import com.bitchat.android.model.mediaFileName
import com.bitchat.core.pushOpJson
import com.google.gson.JsonObject
import com.google.gson.JsonParser

/**
 * Utilities for building human-friendly notification text/previews.
 *
 * Text previews are sanitized via `bitchat-core` (`pushOpJson("sanitize_preview")`) so raw Cashu
 * bearer ecash tokens (`cashuA`/`cashuB`/`cashu:`) and encrypted remote media descriptors
 * (`[bitchat-media:...]`) are never leaked onto lock screens, notifications, or conversation rows.
 */
object NotificationTextUtils {
    /** How the reader's language names what is not text. */
    class Labels(
        val photo: String,
        val voice: String,
        val video: String,
        val file: String,
        val reaction: (emoji: String) -> String
    ) {
        companion object {
            val ENGLISH = Labels("Sent an image", "Sent a voice message", "Sent a video", "Sent a file") { "reacted $it" }
        }
    }

    /**
     * Strips reply quotes and redacts Cashu bearer ecash tokens / encrypted media markers via
     * `bitchat-core`. Falls back to [MessageReplyCodec.bodyOf] if FFI serialization fails.
     */
    fun sanitizePreview(raw: String): String {
        val body = MessageReplyCodec.bodyOf(raw)
        return try {
            val req = JsonObject().apply { addProperty("raw", body) }
            val resp = JsonParser.parseString(pushOpJson("sanitize_preview", req.toString())).asJsonObject
            resp.get("preview")?.asString ?: body
        } catch (_: Exception) {
            body
        }
    }

    /**
     * Build a user-friendly notification preview for private messages, especially attachments.
     * Examples:
     * - Image: "Sent an image"
     * - Audio: "Sent a voice message"
     * - Video: "Sent a video"
     * - File: "file.pdf" or "Sent a file"
     * - Reaction: "reacted 👍"
     * - Reply: what its author wrote, without the quote (redacting Cashu / media markers)
     * - Text: sanitized message content
     */
    fun buildPrivateMessagePreview(message: BitchatMessage, labels: Labels = Labels.ENGLISH): String {
        return try {
            when (message.type) {
                BitchatMessageType.Image -> labels.photo
                BitchatMessageType.Audio -> labels.voice
                BitchatMessageType.Video -> labels.video
                BitchatMessageType.File -> {
                    // Show just the filename (not the full path)
                    val name = message.mediaFileName
                    if (name.isNotBlank()) name else labels.file
                }
                else -> MessageReactionCodec.parse(message)?.let { labels.reaction(it.emoji) }
                    ?: sanitizePreview(message.content)
            }
        } catch (_: Exception) {
            // Fallback to original content on any error
            message.content
        }
    }
}
