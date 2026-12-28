package com.bitchat.android.features.video

import com.bitchat.core.LiveVideoCongestionControllerFfi

/**
 * Sender-side rate control for a live stream, backed by `bitchat-core`'s
 * [LiveVideoCongestionControllerFfi].
 */
class LiveVideoCongestionController(
    maxBitrate: Int,
    minBitrate: Int = minOf(maxBitrate * 3 / 10, 12_000).coerceAtLeast(1_000),
    highWater: Int = 16,
    skipWater: Int = 48,
    lowWater: Int = 4,
    /** Packets per second the route carries without any viewer report; 0 leaves it unlimited. */
    initialPacketRate: Int = 0,
    /** Ceiling for [packetRate] however good the reports are. */
    maxPacketRate: Int = initialPacketRate,
    /** Bits per second sent besides video (sound). */
    otherBitrate: Int = 0,
    /** Share of parity packets on top of source packets. */
    parityRatio: Double = 0.2
) {
    data class Decision(
        val bitrate: Int,
        val skipVideo: Boolean,
        val requestKeyframe: Boolean,
        /** Target capture frame-rate multiplier (0.35..1.0); drops frames pre-encode without breaking GOPs. */
        val fpsScale: Double = 1.0,
        /**
         * Parity multiplier: below 1 sheds delta-block parity under congestion, above 1 adds
         * parity while viewers report loss that no queue explains.
         */
        val parityScale: Double = 1.0,
        /** Packets per second the pacer may send. */
        val packetRate: Double = 0.0
    )

    companion object {
        /** A report older than this says nothing about the path as it is now. */
        const val FEEDBACK_FRESH_MS = 3_500L
        /** Queue delay at the viewer below which the path counts as keeping up. */
        const val CALM_DELAY_MS = 120
        /** Queue delay above which the packet rate stops climbing. */
        const val CLIMB_DELAY_MS = 60
        /** Queue delay from which the sender backs off. */
        const val HIGH_DELAY_MS = 300
        /** Queue delay from which video is skipped until the queue drains. */
        const val SKIP_DELAY_MS = 1_200
    }

    private val core = LiveVideoCongestionControllerFfi(
        maxBitrate = maxBitrate,
        minBitrate = minBitrate,
        highWater = highWater,
        skipWater = skipWater,
        lowWater = lowWater,
        initialPacketRate = initialPacketRate,
        maxPacketRate = maxPacketRate,
        otherBitrate = otherBitrate,
        parityRatio = parityRatio
    )

    val packetRate: Double get() = core.packetRate()
    val bitrate: Int get() = core.bitrate()
    val skipping: Boolean get() = core.skipping()
    val skipEpisodes: Int get() = core.skipEpisodes().toInt()
    val fpsScale: Double get() = core.fpsScale()
    val parityScale: Double get() = core.parityScale()
    /** Latest queue delay a viewer reported, or -1 when none is fresh. */
    val reportedDelayMs: Int get() = core.reportedDelayMs()

    /** Updates queue thresholds when transport budget changes without wiping adapted state. */
    fun updateWatermarks(highWater: Int, skipWater: Int) {
        core.updateWatermarks(highWater, skipWater)
    }

    /**
     * A report from [viewer]. With several viewers the slowest one decides, because every
     * viewer gets the same stream.
     */
    fun onFeedback(viewer: String, queueDelayMs: Int, received: Int, expected: Int, nowMs: Long) {
        core.onFeedback(viewer, queueDelayMs, received, expected, nowMs)
    }

    /**
     * [backlog] is the depth of this phone's own send queues, [sentPacketRate] how many packets
     * a second it sent lately (negative when unknown).
     */
    fun onBacklog(backlog: Int, nowMs: Long, sentPacketRate: Double = -1.0): Decision {
        val d = core.onBacklog(backlog, nowMs, sentPacketRate)
        return Decision(
            bitrate = d.bitrate,
            skipVideo = d.skipVideo,
            requestKeyframe = d.requestKeyframe,
            fpsScale = d.fpsScale,
            parityScale = d.parityScale,
            packetRate = d.packetRate
        )
    }
}
