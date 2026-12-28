package com.bitchat.android.features.video

import com.bitchat.core.LiveVideoOutputFfi
import com.bitchat.core.VideoBurstKindFfi
import com.bitchat.core.VideoBurstPacketFfi
import com.bitchat.core.VideoStreamAssemblerFfi

/** Output of [VideoStreamAssembler], in decode order per track. */
sealed interface LiveVideoOutput {
    data class Config(val config: LiveVideoConfig) : LiveVideoOutput

    /** A decodable video access unit: a keyframe, or a picture whose reference was released. */
    class Video(
        val sequence: Long,
        val ptsMs: Long,
        val keyframe: Boolean,
        val data: ByteArray,
        /** No later picture is predicted from this one. */
        val discardable: Boolean = false
    ) : LiveVideoOutput

    class Audio(val sequence: Long, val ptsMs: Long, val data: ByteArray) : LiveVideoOutput

    /** Video units that were lost (or undecodable after a loss) and skipped. */
    data class VideoSkipped(val units: Int) : LiveVideoOutput

    data class Ended(val durationMs: Long) : LiveVideoOutput
    data object Canceled : LiveVideoOutput
}

data class LiveVideoReceiveStats(
    val packets: Int,
    val bytes: Long,
    val recoveredShards: Int,
    val videoUnits: Int,
    val audioUnits: Int,
    val skippedVideoUnits: Int,
    /** Packet loss over the most recent sequence window, 0.0..1.0. */
    val recentLoss: Double,
    /** Pictures cannot be decoded until a keyframe arrives; the viewer asks the streamer for one. */
    val needsKeyframe: Boolean = false
)

/**
 * Receiver state machine for one live video stream, backed by `bitchat-core`'s
 * [VideoStreamAssemblerFfi] sharing [clock]'s underlying Rust [LivePlayoutClockFfi].
 */
class VideoStreamAssembler(
    val clock: LivePlayoutClock = LivePlayoutClock(),
    maxUnitBytes: Int = 256 * 1024
) {
    private val core = VideoStreamAssemblerFfi(clock.core, maxUnitBytes.coerceAtLeast(1).toUInt())

    val config: LiveVideoConfig? get() = core.config()?.toAndroidConfig()

    /** The sender's END arrived; anything still missing is tail loss, not a pause. */
    val endReceived: Boolean get() = core.endReceived()

    val isFinished: Boolean get() = core.isFinished()

    /**
     * A picture was withheld because what it was predicted from is missing, and no keyframe has
     * arrived since: the viewer should ask the streamer for one. False while a new stream's
     * first keyframe is still on its way.
     */
    val needsKeyframe: Boolean get() = core.needsKeyframe()

    fun stats(): LiveVideoReceiveStats {
        val s = core.stats()
        return LiveVideoReceiveStats(
            packets = s.packets.toInt(),
            bytes = s.bytes,
            recoveredShards = s.recoveredShards.toInt(),
            videoUnits = s.videoUnits.toInt(),
            audioUnits = s.audioUnits.toInt(),
            skippedVideoUnits = s.skippedVideoUnits.toInt(),
            recentLoss = s.recentLoss,
            needsKeyframe = s.needsKeyframe
        )
    }

    fun onPacket(packet: VideoBurstPacket, sizeBytes: Int, nowMs: Long): List<LiveVideoOutput> =
        core.onPacket(
            packet = packet.toCoreBurstPacket(),
            sizeBytes = sizeBytes.coerceAtLeast(0).toUInt(),
            nowMs = nowMs
        ).map(LiveVideoOutputFfi::toAndroidOutput)

    /** Skips gaps whose deadline passed; call periodically. */
    fun onTick(nowMs: Long): List<LiveVideoOutput> =
        core.onTick(nowMs).map(LiveVideoOutputFfi::toAndroidOutput)

    /**
     * Releases everything buffered (skipping open gaps) without ending the stream, so a viewer
     * whose link went quiet keeps all it received and can carry on when packets return.
     */
    fun drain(): List<LiveVideoOutput> =
        core.drain().map(LiveVideoOutputFfi::toAndroidOutput)

    /** Forces every buffered unit out (skipping all gaps) and ends the stream. */
    fun flush(): List<LiveVideoOutput> =
        core.flush().map(LiveVideoOutputFfi::toAndroidOutput)
}

private fun VideoBurstPacket.toCoreBurstPacket(): VideoBurstPacketFfi = VideoBurstPacketFfi(
    streamId = streamID,
    sequence = sequence.toUShort(),
    kind = when (val k = kind) {
        is VideoBurstPacket.Kind.Start -> VideoBurstKindFfi.Start(k.config.toCoreConfig())
        is VideoBurstPacket.Kind.Data -> VideoBurstKindFfi.Data(
            block = k.block.toUShort(),
            index = k.index.toUByte(),
            entriesRegion = k.entriesRegion
        )
        is VideoBurstPacket.Kind.Parity -> VideoBurstKindFfi.Parity(
            block = k.block.toUShort(),
            parityIndex = k.parityIndex.toUByte(),
            sourceCount = k.sourceCount.toUByte(),
            parityCount = k.parityCount.toUByte(),
            symbol = k.symbol
        )
        is VideoBurstPacket.Kind.End -> VideoBurstKindFfi.End(
            durationMs = k.durationMs.toUInt(),
            videoUnits = k.videoUnits.toUShort(),
            audioUnits = k.audioUnits.toUShort(),
            packets = k.packets.toUShort()
        )
        VideoBurstPacket.Kind.Canceled -> VideoBurstKindFfi.Canceled
        is VideoBurstPacket.Kind.Feedback -> VideoBurstKindFfi.Feedback(
            needsKeyframe = k.needsKeyframe,
            queueDelayMs = k.queueDelayMs.toUShort(),
            received = k.received.toUShort(),
            expected = k.expected.toUShort()
        )
    }
)

private fun LiveVideoOutputFfi.toAndroidOutput(): LiveVideoOutput = when (this) {
    is LiveVideoOutputFfi.Config -> LiveVideoOutput.Config(config.toAndroidConfig())
    is LiveVideoOutputFfi.Video -> LiveVideoOutput.Video(
        sequence = sequence,
        ptsMs = ptsMs,
        keyframe = keyframe,
        data = data,
        discardable = discardable
    )
    is LiveVideoOutputFfi.Audio -> LiveVideoOutput.Audio(
        sequence = sequence,
        ptsMs = ptsMs,
        data = data
    )
    is LiveVideoOutputFfi.VideoSkipped -> LiveVideoOutput.VideoSkipped(units.toInt())
    is LiveVideoOutputFfi.Ended -> LiveVideoOutput.Ended(durationMs)
    LiveVideoOutputFfi.Canceled -> LiveVideoOutput.Canceled
}
