package com.bitchat.android.spam

import com.bitchat.core.SpamFilterConfig as CoreSpamFilterConfig
import com.bitchat.core.spamDefaultConfig

internal val coreSpamDefaults: CoreSpamFilterConfig by lazy { spamDefaultConfig() }

/**
 * Tunables for [SpamFilter]. Defaults are sourced from shared Rust `bitchat-core`
 * (`spamDefaultConfig()`) so iOS and Android share identical production limits.
 */
data class SpamFilterConfig(
    /** Messages per sender: a burst of 6, then one more every 10 seconds. */
    val messageBucket: TokenBucketConfig = TokenBucketConfig(
        capacity = coreSpamDefaults.messageBucket.capacity,
        refillPerSecond = coreSpamDefaults.messageBucket.refillPerSecond
    ),
    /** Characters per sender: 1200 per minute, refilled continuously (20 per second). */
    val characterBucket: TokenBucketConfig = TokenBucketConfig(
        capacity = coreSpamDefaults.characterBucket.capacity,
        refillPerSecond = coreSpamDefaults.characterBucket.refillPerSecond
    ),
    /** Links per sender: 2 per minute, refilled continuously (one every 30 seconds). */
    val linkBucket: TokenBucketConfig = TokenBucketConfig(
        capacity = coreSpamDefaults.linkBucket.capacity,
        refillPerSecond = coreSpamDefaults.linkBucket.refillPerSecond
    ),
    val repetition: RepetitionConfig = RepetitionConfig(),
    /**
     * How far in the past a message timestamp is trusted for live traffic; older or future
     * timestamps are clamped into [now - maxBackdateMs, now].
     */
    val maxBackdateMs: Long = coreSpamDefaults.maxBackdateMs,
    /** Least recently active senders beyond this are forgotten. */
    val maxTrackedSenders: Int = coreSpamDefaults.maxTrackedSenders.toInt(),
    /** Verdicts remembered by message ID so multi-transport duplicates are judged once. */
    val maxRememberedVerdicts: Int = coreSpamDefaults.maxRememberedVerdicts.toInt()
)

data class TokenBucketConfig(
    val capacity: Double,
    val refillPerSecond: Double
)

data class RepetitionConfig(
    /** Messages shorter than this (in characters) are never checked for repeated characters. */
    val minRepeatedCharactersLength: Int = coreSpamDefaults.repetition.minRepeatedCharactersLength.toInt(),
    /** Hide when some shift of the message matches itself at this fraction of positions. */
    val repeatedCharactersThreshold: Double = coreSpamDefaults.repetition.repeatedCharactersThreshold,
    /** Messages shorter than this are never compared with the sender's history. */
    val minRepeatedMessageLength: Int = coreSpamDefaults.repetition.minRepeatedMessageLength.toInt(),
    /** Two messages count as the same when their best alignment matches this fraction. */
    val repeatedMessageSimilarity: Double = coreSpamDefaults.repetition.repeatedMessageSimilarity,
    /** How many near-copies of one text a sender may post within [historyWindowMs]. */
    val allowedRepeats: Int = coreSpamDefaults.repetition.allowedRepeats.toInt(),
    /**
     * How many near-copies of a text *other* senders may already have posted within
     * [historyWindowMs] before it is hidden. Catches spam spread over many identities.
     */
    val crossUserAllowedRepeats: Int = coreSpamDefaults.repetition.crossUserAllowedRepeats.toInt(),
    /** Messages shorter than this are never compared across senders; short replies coincide. */
    val crossUserMinLength: Int = coreSpamDefaults.repetition.crossUserMinLength.toInt(),
    /** Recent messages from all senders kept for the cross-user comparison. */
    val crossUserHistorySize: Int = coreSpamDefaults.repetition.crossUserHistorySize.toInt(),
    /** Recent messages per sender kept for comparison. */
    val historySize: Int = coreSpamDefaults.repetition.historySize.toInt(),
    val historyWindowMs: Long = coreSpamDefaults.repetition.historyWindowMs,
    /** Longer messages are analyzed on their first N characters only, bounding CPU per message. */
    val maxAnalyzedLength: Int = coreSpamDefaults.repetition.maxAnalyzedLength.toInt(),
    /** Messages are compared with others on their first N characters only. */
    val maxComparedLength: Int = coreSpamDefaults.repetition.maxComparedLength.toInt(),
    /** Correlation peaks combined per comparison; extra peaks absorb inserted or deleted text. */
    val maxAlignmentPeaks: Int = coreSpamDefaults.repetition.maxAlignmentPeaks.toInt(),
    /** Extra peaks only count runs of at least this many matching characters. */
    val minPeakRun: Int = coreSpamDefaults.repetition.minPeakRun.toInt(),
    /** Pairs sharing fewer trigrams than this fraction skip the full comparison. */
    val minSharedTrigrams: Double = coreSpamDefaults.repetition.minSharedTrigrams
)
