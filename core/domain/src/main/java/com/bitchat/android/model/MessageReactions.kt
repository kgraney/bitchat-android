package com.bitchat.android.model

import com.bitchat.core.InteractionMessageKindFfi
import com.bitchat.core.TimelineMessageRefFfi
import com.bitchat.core.encodeReaction as coreEncodeReaction
import com.bitchat.core.interactionAggregateReactions
import com.bitchat.core.interactionIsOwnMessage
import com.bitchat.core.interactionIsReactionRemoval
import com.bitchat.core.interactionLatestMessageIdForPreview
import com.bitchat.core.interactionReactionTargetId
import com.bitchat.core.parseReaction as coreParseReaction

data class ParsedReaction(val targetShortID: String, val emoji: String)

/** One emoji under a message: how many people chose it, and whether this user is one of them. */
data class MessageReaction(val emoji: String, val count: Int, val isMine: Boolean)

/** Reactions by target message ID, plus the control messages that must not be shown as text. */
data class ReactionSummary(
    val byMessageID: Map<String, List<MessageReaction>>,
    val controlMessageIDs: Set<String>
) {
    companion object {
        val EMPTY = ReactionSummary(emptyMap(), emptySet())
    }
}

/** A conversation as it is shown: the messages people wrote, and the reactions on them. */
data class ReactionTimeline(
    val messages: List<BitchatMessage>,
    val summary: ReactionSummary
)

/** Converts a [BitchatMessage] into the shared Rust FFI timeline projection. */
fun BitchatMessage.toCoreTimelineRef(): TimelineMessageRefFfi = TimelineMessageRefFfi(
    id = id,
    // `bitchat-core` reserves exact lowercase `"system"` for app notices while comparing sender
    // names case-insensitively in quote lookup (`canonical_nickname`). Capitalizing a real peer
    // named `"system"` keeps app notices distinct from people who choose that nickname.
    sender = when {
        isAppNotice -> MessageReactionCodec.SYSTEM_SENDER
        sender == MessageReactionCodec.SYSTEM_SENDER -> "System"
        else -> sender
    },
    content = content,
    kind = when (type) {
        BitchatMessageType.Message -> InteractionMessageKindFfi.TEXT
        BitchatMessageType.Audio -> InteractionMessageKindFfi.AUDIO
        BitchatMessageType.Image -> InteractionMessageKindFfi.IMAGE
        BitchatMessageType.File,
        BitchatMessageType.Video -> InteractionMessageKindFfi.FILE
    },
    timestampMs = timestamp.time.coerceAtLeast(0L).toULong(),
    isPrivate = isPrivate,
    senderPeerId = senderPeerID,
    senderNostrPubkey = senderNostrPubkey,
    wireMessageId = wireMessageID,
    isBridged = isBridged,
    bridgeRadioMessageIdHint = bridgeRadioMessageIdHint
)

/**
 * Wire format for emoji reactions, shared with iOS `MessageInteractionCodec.parseReaction`.
 *
 * A reaction is an ordinary message whose whole content is
 * `[react:<first 8 characters of the target message ID>:<emoji>]`. Sending the same one again
 * removes it.
 */
object MessageReactionCodec {
    val QUICK_REACTIONS = listOf("👍", "❤️", "😂", "😮", "😢", "🔥")

    fun encode(emoji: String, targetID: String): String =
        coreEncodeReaction(emoji, targetID)

    /** Wire-format parser delegated to `bitchat-core` for exact iOS/Android parity. */
    fun parse(content: String): ParsedReaction? =
        coreParseReaction(content)?.let { ParsedReaction(it.targetShortId, it.emoji) }

    /** The reaction carried by [message], or null when it should be shown as a normal message. */
    fun parse(message: BitchatMessage): ParsedReaction? =
        if (message.type != BitchatMessageType.Message || message.isAppNotice) null
        else parse(message.content)

    fun isReaction(message: BitchatMessage): Boolean = parse(message) != null

    const val SYSTEM_SENDER = "system"
}

/** Which message a reaction names, by the ID every device knows it by. */
object ReactionTargets {
    /**
     * The ID other devices know [message] by, or null when they share none and a reaction could
     * never reach it: public media and files and raw private media, whose ID each device invents,
     * and an own location-channel message that has not been published yet.
     */
    fun targetID(message: BitchatMessage): String? =
        if (message.isAppNotice) null
        else interactionReactionTargetId(message.toCoreTimelineRef())

    /** Local echoes in location channels carry this instead of the per-geohash public key. */
    internal const val OWN_GEOHASH_SENDER_PREFIX = "geohash:"
}

/** How reactions accumulate over a conversation: each repeat by the same person toggles it. */
object ReactionHistory {
    /**
     * Whether [message] took back a reaction, given the [conversation] it belongs to (which may
     * already contain it). [isGroup] is true for a group conversation.
     */
    fun isRemoval(
        message: BitchatMessage,
        conversation: List<BitchatMessage>,
        isOwn: (BitchatMessage) -> Boolean,
        isGroup: Boolean = false
    ): Boolean {
        val (myPeerID, myNickname, refs) = projectWithOwnMatcher(conversation, isOwn)
        val msgRef = projectSingle(message, isOwn)
        return interactionIsReactionRemoval(
            message = msgRef,
            conversation = refs,
            myPeerId = myPeerID,
            myNickname = myNickname,
            isGroup = isGroup
        )
    }

    /**
     * The newest message worth previewing in a conversation list, from [messages] in order. A
     * reaction that was taken back is skipped together with its removal.
     */
    fun latestForPreview(
        messages: List<BitchatMessage>,
        isOwn: (BitchatMessage) -> Boolean,
        isGroup: Boolean = false
    ): BitchatMessage? {
        if (messages.isEmpty()) return null
        val (myPeerID, myNickname, refs) = projectWithOwnMatcher(messages, isOwn)
        val winnerId = interactionLatestMessageIdForPreview(
            messages = refs,
            myPeerId = myPeerID,
            myNickname = myNickname,
            isGroup = isGroup
        ) ?: return null
        return messages.lastOrNull { it.id == winnerId }
    }
}

/**
 * Folds reaction messages into per-message counts via `bitchat-core`.
 */
class ReactionAggregator {
    /**
     * [messages] without their reaction messages, and the reactions those carried. [isGroup] is
     * true for a group conversation.
     */
    fun timeline(
        messages: List<BitchatMessage>,
        isOwn: (BitchatMessage) -> Boolean,
        isGroup: Boolean = false
    ): ReactionTimeline {
        val summary = summarize(messages, isOwn, isGroup)
        val visible = if (summary.controlMessageIDs.isEmpty()) messages
        else messages.filterNot { it.id in summary.controlMessageIDs }
        return ReactionTimeline(visible, summary)
    }

    fun summarize(
        messages: List<BitchatMessage>,
        isOwn: (BitchatMessage) -> Boolean,
        isGroup: Boolean = false
    ): ReactionSummary {
        if (messages.isEmpty()) return ReactionSummary.EMPTY
        val (myPeerID, myNickname, refs) = projectWithOwnMatcher(messages, isOwn)
        val plan = interactionAggregateReactions(
            messages = refs,
            myPeerId = myPeerID,
            myNickname = myNickname,
            isGroup = isGroup
        )
        if (plan.controlMessageIds.isEmpty()) return ReactionSummary.EMPTY
        return ReactionSummary(
            byMessageID = plan.byMessage.associate { group ->
                group.messageId to group.reactions.map {
                    MessageReaction(
                        emoji = it.emoji,
                        count = it.count.toInt(),
                        isMine = it.isMine
                    )
                }
            },
            controlMessageIDs = plan.controlMessageIds.toSet()
        )
    }
}

/** Text handling that must match Swift exactly where both apps hash or compare the result. */
object SwiftText {
    /** `String.trimmingCharacters(in: .whitespacesAndNewlines)`. */
    fun trimWhitespaceAndNewlines(text: String): String = text.trim(::isWhitespaceOrNewline)

    /** `String.trimmingCharacters(in: .whitespaces)`: spaces and tab, but not line breaks. */
    fun trimWhitespaces(text: String): String = text.trim(::isWhitespace)

    /** Swift's `CharacterSet.whitespaces`: Unicode space separators and tab. */
    fun isWhitespace(char: Char): Boolean =
        char == '\t' || Character.getType(char).toByte() == Character.SPACE_SEPARATOR

    /** Swift's `CharacterSet.whitespacesAndNewlines`: Unicode spaces, tab and line breaks. */
    fun isWhitespaceOrNewline(char: Char): Boolean = when (char) {
        '\t', '\n', '\u000B', '\u000C', '\r', '\u0085' -> true
        else -> when (Character.getType(char).toByte()) {
            Character.SPACE_SEPARATOR,
            Character.LINE_SEPARATOR,
            Character.PARAGRAPH_SEPARATOR -> true
            else -> false
        }
    }
}

/** Which messages this user sent, for telling their reactions from everyone else's. */
object OwnMessages {
    /**
     * Matches by the current peer ID, a location-channel echo, or, in a one-to-one chat only,
     * the nickname: the peer ID changes between sessions, and a stored chat holds only two
     * people. In public chats anyone can take a nickname, so it proves nothing there.
     */
    fun matcher(myPeerID: String, nickname: String?): (BitchatMessage) -> Boolean =
        CoreOwnMessageMatcher(myPeerID, nickname)
}

private class CoreOwnMessageMatcher(
    val myPeerID: String,
    val nickname: String?
) : (BitchatMessage) -> Boolean {
    override fun invoke(message: BitchatMessage): Boolean =
        interactionIsOwnMessage(message.toCoreTimelineRef(), myPeerID, nickname)
}

private const val CUSTOM_OWN_SYNTHETIC_PEER_ID = "__bitchat_custom_own__"

private fun projectSingle(
    message: BitchatMessage,
    isOwn: (BitchatMessage) -> Boolean
): TimelineMessageRefFfi {
    val ref = message.toCoreTimelineRef()
    if (isOwn is CoreOwnMessageMatcher) return ref
    if (!MessageReactionCodec.isReaction(message)) return ref
    return if (isOwn(message)) {
        ref.copy(senderPeerId = CUSTOM_OWN_SYNTHETIC_PEER_ID)
    } else {
        ref.copy(
            senderPeerId = ref.senderPeerId?.takeUnless {
                it.equals(CUSTOM_OWN_SYNTHETIC_PEER_ID, ignoreCase = true) ||
                    it.startsWith(ReactionTargets.OWN_GEOHASH_SENDER_PREFIX)
            }
        )
    }
}

private fun projectWithOwnMatcher(
    messages: List<BitchatMessage>,
    isOwn: (BitchatMessage) -> Boolean
): Triple<String, String?, List<TimelineMessageRefFfi>> =
    if (isOwn is CoreOwnMessageMatcher) {
        Triple(isOwn.myPeerID, isOwn.nickname, messages.map { it.toCoreTimelineRef() })
    } else {
        Triple(CUSTOM_OWN_SYNTHETIC_PEER_ID, null, messages.map { projectSingle(it, isOwn) })
    }
