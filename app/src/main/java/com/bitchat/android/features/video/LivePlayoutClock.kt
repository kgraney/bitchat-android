package com.bitchat.android.features.video

import com.bitchat.core.LivePlayoutClockFfi
import com.bitchat.core.LiveQueueDelayEstimatorFfi

/**
 * Decides when each moment of a stream is shown and heard, backed by `bitchat-core`'s
 * [LivePlayoutClockFfi]. Pictures and sound share the same underlying Rust clock instance.
 */
class LivePlayoutClock(
    delayMs: Long = DEFAULT_DELAY_MS,
    windowMs: Long = 4_000L
) {
    companion object {
        /** Used until the stream announces its repair window. */
        const val DEFAULT_DELAY_MS = 900L

        /** Added to the repair window: time for the last parity packet to travel and be used. */
        const val MARGIN_MS = 250L
    }

    internal val core = LivePlayoutClockFfi(delayMs, windowMs)

    var delayMs: Long
        get() = core.delayMs()
        set(value) {
            core.setDelayMs(value)
        }

    /** A unit stamped [ptsMs] began arriving at [arrivalMs]. */
    fun observe(ptsMs: Long, arrivalMs: Long) {
        core.observe(ptsMs, arrivalMs)
    }

    /** When [ptsMs] is due, on the clock [observe] was fed with; null before the first unit. */
    fun dueMs(ptsMs: Long): Long? = core.dueMs(ptsMs)

    /** The stream time that is due at [nowMs]; null before the first unit. */
    fun ptsDueAt(nowMs: Long): Long? = core.ptsDueAt(nowMs)
}

/**
 * Viewer's estimate of how long packets wait in queues on their way, backed by `bitchat-core`'s
 * [LiveQueueDelayEstimatorFfi].
 */
class LiveQueueDelayEstimator(
    windowMs: Long = 30_000L,
    /** How far back a report looks: long enough to span a Bluetooth burst, short enough to be current. */
    recentMs: Long = 300L
) {
    private val core = LiveQueueDelayEstimatorFfi(windowMs, recentMs)

    /** A packet stamped [sentMs] on the sender's clock arrived at [arrivalMs] on this one. */
    fun onPacket(sentMs: Long, arrivalMs: Long) {
        core.onPacket(sentMs, arrivalMs)
    }

    /** What [takeDelayMs] would return, without starting a new interval. */
    fun peekDelayMs(): Int? = core.peekDelayMs()?.toInt()

    /**
     * Queue delay now, in ms: the fastest of the latest packets against the fastest seen lately.
     * Null when no packet arrived since the last call.
     */
    fun takeDelayMs(): Int? = core.takeDelayMs()?.toInt()
}
