package com.bitchat.android.spam

import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.BitchatMessageType
import com.bitchat.core.RepetitionConfig as CoreRepetitionConfig
import com.bitchat.core.SpamFilter as CoreSpamFilter
import com.bitchat.core.SpamFilterConfig as CoreSpamFilterConfig
import com.bitchat.core.SpamVerdict as CoreSpamVerdict
import com.bitchat.core.TokenBucketConfig as CoreTokenBucketConfig
import com.bitchat.core.spamDefaultConfig
import com.bitchat.core.spamIsReactionControl
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class SpamVerdict {
    ALLOWED,
    MESSAGE_RATE,
    CHARACTER_RATE,
    LINK_RATE,
    REPEATED_MESSAGE,
    REPEATED_ACROSS_USERS,
    REPEATED_CHARACTERS;

    val isSpam: Boolean get() = this != ALLOWED

    internal companion object {
        fun fromCore(verdict: CoreSpamVerdict): SpamVerdict = when (verdict) {
            CoreSpamVerdict.ALLOWED -> ALLOWED
            CoreSpamVerdict.MESSAGE_RATE -> MESSAGE_RATE
            CoreSpamVerdict.CHARACTER_RATE -> CHARACTER_RATE
            CoreSpamVerdict.LINK_RATE -> LINK_RATE
            CoreSpamVerdict.REPEATED_MESSAGE -> REPEATED_MESSAGE
            CoreSpamVerdict.REPEATED_ACROSS_USERS -> REPEATED_ACROSS_USERS
            CoreSpamVerdict.REPEATED_CHARACTERS -> REPEATED_CHARACTERS
        }
    }
}

/**
 * Decides whether an incoming public message should be hidden.
 *
 * All rate-limiting, repetition detection, sender LRU, and verdict caching run inside
 * `bitchat-core` (`com.bitchat.core.SpamFilter`) for exact iOS/Android parity.
 */
class SpamFilter(
    config: SpamFilterConfig = SpamFilterConfig(),
    private val clock: () -> Long = System::currentTimeMillis
) {
    private val core = CoreSpamFilter(config.toCore())

    var enabled: Boolean
        get() = core.isEnabled()
        set(value) {
            core.setEnabled(value)
        }

    /** Changing the limits forgets every sender, so new budgets start full. */
    @Volatile
    var config: SpamFilterConfig = config
        set(value) {
            synchronized(this) {
                field = value
                core.setConfig(value.toCore())
            }
        }

    /** Debug: let spam through and record its verdict in [flagged] so the chat can mark it. */
    @Volatile
    var debugBypass: Boolean = false

    private val _flagged = MutableStateFlow<Map<String, SpamVerdict>>(emptyMap())

    /** Verdicts of spam shown because of [debugBypass], by message ID. */
    val flagged: StateFlow<Map<String, SpamVerdict>> = _flagged.asStateFlow()

    /**
     * Returns true when [message] must be kept out of the chat. With [debugBypass] on, spam is
     * let through and recorded in [flagged] instead.
     */
    fun shouldHide(message: BitchatMessage, senderKey: String): Boolean {
        val verdict = check(message, senderKey)
        if (!verdict.isSpam) return false
        if (!debugBypass) return true
        _flagged.update { current ->
            if (current[message.id] == verdict) current
            else (current + (message.id to verdict)).entries
                .toList()
                .takeLast(MAX_FLAGGED)
                .associate { it.key to it.value }
        }
        return false
    }

    /** Checks a received message; [senderKey] must identify the author stably within a transport. */
    fun check(message: BitchatMessage, senderKey: String): SpamVerdict = check(
        senderKey = senderKey,
        messageId = message.id,
        content = message.content,
        timestampMs = message.timestamp.time,
        // A reaction has no prose of its own and the same few repeat across many people, so only
        // the message rate applies to it. Uses bitchat-core's hardened spam_is_reaction_control
        // (combining-mark cap + mention/control-char spoof rejection).
        isText = message.type == BitchatMessageType.Message && !spamIsReactionControl(message.content)
    )

    fun check(
        senderKey: String,
        messageId: String,
        content: String,
        timestampMs: Long,
        isText: Boolean = true
    ): SpamVerdict = SpamVerdict.fromCore(
        core.check(
            senderKey = senderKey,
            messageId = messageId,
            content = content,
            timestampMs = timestampMs,
            nowMs = clock(),
            isText = isText
        )
    )

    /** Forgets all senders, e.g. when the filter is toggled or the app is wiped. */
    fun reset() {
        core.reset()
        _flagged.value = emptyMap()
    }

    companion object {
        private const val MAX_FLAGGED = 500
        private val CORE_DEFAULTS: CoreSpamFilterConfig by lazy { spamDefaultConfig() }

        /** Process-wide filter shared by every transport and geohash handler. */
        val shared = SpamFilter()

        /**
         * True for notices this device generated itself, such as "X favorited you". Every message
         * read off the wire carries the sender's peer ID; only local notices have none. The
         * nickname is no signal, since any peer can call itself "system".
         */
        fun isLocalNotice(message: BitchatMessage): Boolean =
            message.senderPeerID == null && message.sender == "system"

        /** Key for public mesh and mesh channel messages. */
        fun meshSenderKey(message: BitchatMessage): String =
            "mesh:" + (message.senderPeerID ?: message.sender)

        /** Key for geohash messages, by the sender's per-geohash Nostr pubkey. */
        fun nostrSenderKey(pubkeyHex: String): String = "nostr:" + pubkeyHex.lowercase()

        private fun SpamFilterConfig.toCore(): CoreSpamFilterConfig = CoreSpamFilterConfig(
            messageBucket = CoreTokenBucketConfig(messageBucket.capacity, messageBucket.refillPerSecond),
            characterBucket = CoreTokenBucketConfig(characterBucket.capacity, characterBucket.refillPerSecond),
            linkBucket = CoreTokenBucketConfig(linkBucket.capacity, linkBucket.refillPerSecond),
            repetition = CoreRepetitionConfig(
                minRepeatedCharactersLength = repetition.minRepeatedCharactersLength.coerceAtLeast(0).toUInt(),
                repeatedCharactersThreshold = repetition.repeatedCharactersThreshold,
                minRepeatedMessageLength = repetition.minRepeatedMessageLength.coerceAtLeast(0).toUInt(),
                repeatedMessageSimilarity = repetition.repeatedMessageSimilarity,
                allowedRepeats = repetition.allowedRepeats.coerceAtLeast(0).toUInt(),
                crossUserAllowedRepeats = repetition.crossUserAllowedRepeats.coerceAtLeast(0).toUInt(),
                crossUserMinLength = repetition.crossUserMinLength.coerceAtLeast(0).toUInt(),
                crossUserHistorySize = repetition.crossUserHistorySize.coerceAtLeast(0).toUInt(),
                crossUserMaxComparisons = CORE_DEFAULTS.repetition.crossUserMaxComparisons,
                crossUserMaxAlignments = CORE_DEFAULTS.repetition.crossUserMaxAlignments,
                historySize = repetition.historySize.coerceAtLeast(0).toUInt(),
                historyWindowMs = repetition.historyWindowMs,
                maxAnalyzedLength = repetition.maxAnalyzedLength.coerceAtLeast(0).toUInt(),
                maxComparedLength = repetition.maxComparedLength.coerceAtLeast(0).toUInt(),
                maxAlignmentPeaks = repetition.maxAlignmentPeaks.coerceAtLeast(0).toUInt(),
                minPeakRun = repetition.minPeakRun.coerceAtLeast(0).toUInt(),
                minSharedTrigrams = repetition.minSharedTrigrams
            ),
            maxBackdateMs = maxBackdateMs,
            maxTrackedSenders = maxTrackedSenders.coerceAtLeast(0).toUInt(),
            maxRememberedVerdicts = maxRememberedVerdicts.coerceAtLeast(0).toUInt()
        )
    }
}
