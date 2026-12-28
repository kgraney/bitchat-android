package com.bitchat.android.features.video

import com.bitchat.core.LiveMediaUnitFfi
import com.bitchat.core.LiveVideoAudioCodecFfi
import com.bitchat.core.LiveVideoConfigFfi
import com.bitchat.core.LiveVideoFecPolicyFfi
import com.bitchat.core.LiveVideoTrackFfi
import com.bitchat.core.VideoStreamPacketizerFfi
import com.bitchat.core.liveVideoFecParityCount
import com.bitchat.core.liveVideoFecRepairWindowMs

/** One encoded access unit handed to the packetizer. */
class LiveMediaUnit(
    val track: LiveVideoTrack,
    val ptsMs: Long,
    val keyframe: Boolean,
    val data: ByteArray,
    /** Video only: no later picture is predicted from this one, so it may be lost alone. */
    val discardable: Boolean = false
)

/** How much Reed-Solomon parity accompanies each block of source shards, delegated to `bitchat-core`. */
data class LiveVideoFecPolicy(
    val parityRatio: Double,
    val keyframeParityRatio: Double,
    val maxSourceShards: Int = 12,
    /**
     * Longest a small unit waits for company before its shard is sent. A link carries a
     * limited number of packets a second, so full packets matter more than the wait.
     */
    val shardFlushMs: Long = 150L,
    /** Longest a block stays open; its parity follows when it closes. */
    val blockWindowMs: Long = 400L
) {
    /**
     * Longest time between a source shard leaving and the last parity that can rebuild it:
     * what a viewer has to hold pictures and sound back by for repairs to land in time.
     */
    val repairWindowMs: Int get() = liveVideoFecRepairWindowMs(toCoreFecPolicy()).toInt()

    fun parityCount(sourceCount: Int, containsKeyframe: Boolean, scale: Double = 1.0): Int =
        liveVideoFecParityCount(
            policy = toCoreFecPolicy(),
            sourceCount = sourceCount.coerceAtLeast(0).toUInt(),
            containsKeyframe = containsKeyframe,
            scale = scale
        ).toInt()

    internal fun toCoreFecPolicy(): LiveVideoFecPolicyFfi = LiveVideoFecPolicyFfi(
        parityRatio = parityRatio,
        keyframeParityRatio = keyframeParityRatio,
        maxSourceShards = maxSourceShards.coerceAtLeast(1).toUInt(),
        shardFlushMs = shardFlushMs.coerceAtLeast(0L).toULong(),
        blockWindowMs = blockWindowMs.coerceAtLeast(0L).toULong()
    )

    companion object {
        /** Most the sender multiplies its parity by when viewers report loss. */
        const val MAX_PARITY_SCALE = 2.5
    }
}

/**
 * Turns encoded audio/video units into wire packets, backed by `bitchat-core`'s
 * [VideoStreamPacketizerFfi].
 */
class VideoStreamPacketizer(
    val streamID: ByteArray,
    config: LiveVideoConfig,
    fec: LiveVideoFecPolicy,
    maxEntriesRegion: Int = VideoBurstPacket.MAX_ENTRIES_REGION
) {
    private val core = VideoStreamPacketizerFfi(
        streamId = streamID,
        config = config.toCoreConfig(),
        fec = fec.toCoreFecPolicy(),
        maxEntriesRegion = maxEntriesRegion.coerceAtLeast(1).toUInt()
    )

    /** Dynamically adjusted by congestion control (1.0 = full policy, 0.0 = shed delta parity). */
    var parityScale: Double
        get() = core.parityScale()
        set(value) {
            core.setParityScale(value)
        }

    val packetCount: Int get() = core.packetCount().toInt()
    val droppedUnits: Int get() = core.droppedUnits().toInt()
    val parityPackets: Int get() = core.parityPackets().toInt()
    val discardableUnits: Int get() = core.discardableUnits().toInt()
    val needsKeyframe: Boolean get() = core.needsKeyframe()

    fun unitsEmitted(track: LiveVideoTrack): Int = core.unitsEmitted(track.toCoreTrack()).toInt()

    fun start(): List<ByteArray> = core.start()

    fun add(unit: LiveMediaUnit, nowMs: Long): List<ByteArray> = core.add(
        unit = LiveMediaUnitFfi(
            track = unit.track.toCoreTrack(),
            ptsMs = unit.ptsMs,
            keyframe = unit.keyframe,
            data = unit.data,
            discardable = unit.discardable
        ),
        nowMs = nowMs
    )

    /** Emits shards and parity whose latency deadlines have passed. */
    fun tick(nowMs: Long): List<ByteArray> = core.tick(nowMs)

    /**
     * Flushes and emits END. END is repeated ([endCopies]) because a lost END would leave
     * viewers waiting out their reconnect window; receivers treat the copies as duplicates.
     */
    fun finish(durationMs: Long, nowMs: Long, endCopies: Int = 3): List<ByteArray> =
        core.finish(durationMs, nowMs, endCopies.coerceAtLeast(1).toUInt())

    fun cancel(): ByteArray? = core.cancel()
}

internal fun LiveVideoTrack.toCoreTrack(): LiveVideoTrackFfi = when (this) {
    LiveVideoTrack.VIDEO -> LiveVideoTrackFfi.VIDEO
    LiveVideoTrack.AUDIO -> LiveVideoTrackFfi.AUDIO
}

internal fun LiveVideoAudioCodec.toCoreAudioCodec(): LiveVideoAudioCodecFfi = when (this) {
    LiveVideoAudioCodec.NONE -> LiveVideoAudioCodecFfi.NONE
    LiveVideoAudioCodec.AAC_LC_16K_MONO -> LiveVideoAudioCodecFfi.AAC_LC16K_MONO
    LiveVideoAudioCodec.OPUS_16K_MONO -> LiveVideoAudioCodecFfi.OPUS16K_MONO
}

internal fun LiveVideoConfig.toCoreConfig(): LiveVideoConfigFfi = LiveVideoConfigFfi(
    videoCodec = videoCodec.toCoreCodec(),
    width = width.toUShort(),
    height = height.toUShort(),
    fps = fps.toUByte(),
    bitrateKbps = bitrateKbps.toUShort(),
    audioCodec = audioCodec.toCoreAudioCodec(),
    repairWindowMs = repairWindowMs.toUShort()
)

internal fun LiveVideoConfigFfi.toAndroidConfig(): LiveVideoConfig = LiveVideoConfig(
    videoCodec = when (videoCodec) {
        com.bitchat.core.LiveVideoCodecFfi.H264_ANNEX_B -> LiveVideoCodec.H264_ANNEX_B
        com.bitchat.core.LiveVideoCodecFfi.HEVC_ANNEX_B -> LiveVideoCodec.HEVC_ANNEX_B
    },
    width = width.toInt(),
    height = height.toInt(),
    fps = fps.toInt(),
    bitrateKbps = bitrateKbps.toInt(),
    audioCodec = when (audioCodec) {
        LiveVideoAudioCodecFfi.NONE -> LiveVideoAudioCodec.NONE
        LiveVideoAudioCodecFfi.AAC_LC16K_MONO -> LiveVideoAudioCodec.AAC_LC_16K_MONO
        LiveVideoAudioCodecFfi.OPUS16K_MONO -> LiveVideoAudioCodec.OPUS_16K_MONO
    },
    repairWindowMs = repairWindowMs.toInt()
)
