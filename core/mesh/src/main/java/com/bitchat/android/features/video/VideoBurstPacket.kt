package com.bitchat.android.features.video

import com.bitchat.core.LiveVideoAudioCodecFfi
import com.bitchat.core.LiveVideoCodecFfi
import com.bitchat.core.LiveVideoConfigFfi
import com.bitchat.core.LiveVideoEntryFfi
import com.bitchat.core.LiveVideoTrackFfi
import com.bitchat.core.VideoBurstKindFfi
import com.bitchat.core.VideoBurstPacketFfi
import com.bitchat.core.WireException
import com.bitchat.core.liveAudioFramesPack
import com.bitchat.core.liveAudioFramesUnpack
import com.bitchat.core.videoBurstDecodeEntries
import com.bitchat.core.videoBurstDecodePacket
import com.bitchat.core.videoBurstEncodeEntries
import com.bitchat.core.videoBurstEncodePacket
import com.bitchat.core.videoBurstEntryIsValid
import com.bitchat.core.videoBurstIsFeedback
import com.bitchat.core.videoBurstPriorityOf
import com.bitchat.core.videoBurstValidatePacket
import java.io.ByteArrayOutputStream
import java.security.SecureRandom

/** Codec identifiers carried by a live video START packet. */
enum class LiveVideoCodec(val value: Int) {
    /** H.264 (no B-frames), Annex B access units; every IDR carries SPS and PPS in-band. */
    H264_ANNEX_B(0x01),

    /** HEVC Main (no B-frames), Annex B access units; every IRAP carries VPS, SPS and PPS in-band. */
    HEVC_ANNEX_B(0x02);

    companion object {
        fun fromValue(value: Int): LiveVideoCodec? = entries.firstOrNull { it.value == value }
    }
}

/** Optional audio track codec carried by a live video START packet. */
enum class LiveVideoAudioCodec(val value: Int) {
    NONE(0x00),
    /** Raw (ADTS-less) AAC-LC access units, 16 kHz mono, 64 ms each; the same encoding as live voice v1. */
    AAC_LC_16K_MONO(0x01),

    /** Opus, 16 kHz mono: each unit holds one or more 20 ms packets, see [LiveAudioFrames]. */
    OPUS_16K_MONO(0x02);

    companion object {
        fun fromValue(value: Int): LiveVideoAudioCodec? = entries.firstOrNull { it.value == value }
    }
}

/** Stream parameters announced at sequence 0 and repeated before every keyframe. */
data class LiveVideoConfig(
    val videoCodec: LiveVideoCodec,
    val width: Int,
    val height: Int,
    val fps: Int,
    val bitrateKbps: Int,
    val audioCodec: LiveVideoAudioCodec,
    /**
     * Longest time, in ms, between a source shard and the last parity packet that can repair it.
     * Viewers hold pictures and sound back by at least this long, so repairs land before they show.
     */
    val repairWindowMs: Int = 0
) {
    val hasAudio: Boolean get() = audioCodec != LiveVideoAudioCodec.NONE
}

/**
 * Framing of an Opus audio unit: `[length: UInt8][packet]` repeated, one 20 ms packet each.
 * Delegated to `bitchat-core`.
 */
object LiveAudioFrames {
    const val OPUS_PACKET_MS = 20
    const val MAX_PACKETS_PER_UNIT = 6

    fun pack(packets: List<ByteArray>): ByteArray? = liveAudioFramesPack(packets)

    /** Returns null when the unit is malformed. */
    fun unpack(unit: ByteArray): List<ByteArray>? = liveAudioFramesUnpack(unit)
}

/** Media track of one entry inside a data shard. */
enum class LiveVideoTrack(val value: Int) {
    VIDEO(0),
    AUDIO(1);

    companion object {
        fun fromValue(value: Int): LiveVideoTrack? = entries.firstOrNull { it.value == value }
    }
}

/**
 * One fragment (or the whole) of a media unit inside a data shard.
 *
 * `[flags: UInt8][unitSeq: UInt16][ptsMs: UInt32][fragIndex: UInt8][fragCount: UInt8][length: UInt16][bytes]`
 */
class LiveVideoEntry(
    val track: LiveVideoTrack,
    val keyframe: Boolean,
    val unitSequence: Int,
    val ptsMs: Long,
    val fragmentIndex: Int,
    val fragmentCount: Int,
    val bytes: ByteArray,
    /** No later unit is predicted from this one. Video only, never a keyframe. */
    val discardable: Boolean = false,
    /** 1…7 for a video unit that is not a keyframe; 0 for keyframes and audio. */
    val referenceBack: Int = if (track == LiveVideoTrack.VIDEO && !keyframe) 1 else 0
) {
    val encodedSize: Int get() = HEADER_SIZE + bytes.size

    override fun equals(other: Any?): Boolean =
        other is LiveVideoEntry && track == other.track && keyframe == other.keyframe &&
            unitSequence == other.unitSequence && ptsMs == other.ptsMs &&
            fragmentIndex == other.fragmentIndex && fragmentCount == other.fragmentCount &&
            discardable == other.discardable && referenceBack == other.referenceBack &&
            bytes.contentEquals(other.bytes)

    override fun hashCode(): Int {
        var result = track.hashCode()
        result = 31 * result + unitSequence
        result = 31 * result + fragmentIndex
        result = 31 * result + bytes.contentHashCode()
        return result
    }

    companion object {
        const val HEADER_SIZE = 11
        const val MAX_REFERENCE_BACK = 0x07

        fun isValid(entry: LiveVideoEntry): Boolean {
            val core = entry.toCoreOrNull() ?: return false
            return videoBurstEntryIsValid(core)
        }

        internal fun encodeAll(entries: List<LiveVideoEntry>, output: ByteArrayOutputStream) {
            val coreEntries = entries.map { entry ->
                requireNotNull(entry.toCoreOrNull()) { "invalid live video entry" }
            }
            output.write(videoBurstEncodeEntries(coreEntries))
        }

        /** Parses an entries region via `bitchat-core`; returns null when any entry is malformed. */
        fun decodeAll(data: ByteArray, offset: Int = 0, end: Int = data.size): List<LiveVideoEntry>? {
            if (offset < 0 || end < offset || end > data.size) return null
            val slice = if (offset == 0 && end == data.size) data else data.copyOfRange(offset, end)
            return try {
                videoBurstDecodeEntries(slice).map(LiveVideoEntryFfi::toAndroid)
            } catch (_: WireException) {
                null
            }
        }
    }
}

/**
 * One live video packet. Wire encoding, decoding, validation, and priority classification are
 * delegated to `bitchat-core`.
 *
 * Wire format: `[streamID: 8][seq: UInt16 BE][kind: UInt8][body...]`. See docs/LIVE_VIDEO_V1.md.
 */
class VideoBurstPacket private constructor(
    val streamID: ByteArray,
    val sequence: Int,
    val kind: Kind
) {
    sealed interface Kind {
        data class Start(val config: LiveVideoConfig) : Kind

        /** Systematic FEC source shard: [entriesRegion] is the coded symbol body. */
        class Data(val block: Int, val index: Int, val entriesRegion: ByteArray) : Kind {
            override fun equals(other: Any?): Boolean =
                other is Data && block == other.block && index == other.index &&
                    entriesRegion.contentEquals(other.entriesRegion)

            override fun hashCode(): Int = (block * 31 + index) * 31 + entriesRegion.contentHashCode()
        }

        /** Reed-Solomon parity shard over the `k` source symbols of [block]. */
        class Parity(
            val block: Int,
            val parityIndex: Int,
            val sourceCount: Int,
            val parityCount: Int,
            val symbol: ByteArray
        ) : Kind {
            override fun equals(other: Any?): Boolean =
                other is Parity && block == other.block && parityIndex == other.parityIndex &&
                    sourceCount == other.sourceCount && parityCount == other.parityCount &&
                    symbol.contentEquals(other.symbol)

            override fun hashCode(): Int = (block * 31 + parityIndex) * 31 + symbol.contentHashCode()
        }

        data class End(
            val durationMs: Long,
            val videoUnits: Int,
            val audioUnits: Int,
            val packets: Int
        ) : Kind

        data object Canceled : Kind

        /**
         * Sent by a viewer to the streamer, never by the streamer. [queueDelayMs] is how much
         * later packets arrive now than the fastest ones did; [received] of [expected] packets
         * arrived since the viewer's previous report.
         */
        data class Feedback(
            val needsKeyframe: Boolean,
            val queueDelayMs: Int,
            val received: Int,
            val expected: Int
        ) : Kind
    }

    fun encode(): ByteArray {
        val core = requireNotNull(toCorePacketOrNull(streamID, sequence, kind)) {
            "invalid video burst packet"
        }
        return videoBurstEncodePacket(core)
    }

    companion object {
        const val VERSION = 1
        const val STREAM_ID_SIZE = 8
        const val HEADER_SIZE = STREAM_ID_SIZE + 2 + 1
        const val DATA_HEADER_SIZE = HEADER_SIZE + 3
        const val PARITY_HEADER_SIZE = HEADER_SIZE + 7

        /**
         * Whole-packet ceiling. Keeps a Noise-wrapped, signed, source-routed (up to four hops)
         * live video packet under the 512-byte BLE fragmentation threshold.
         */
        const val MAX_PACKET_BYTES = 352

        /** Largest entries region: a parity symbol (`[len: UInt16][region]`) must fit too. */
        const val MAX_ENTRIES_REGION = MAX_PACKET_BYTES - PARITY_HEADER_SIZE - 2
        const val MAX_BLOCK_SOURCE_SHARDS = 32
        const val MAX_BLOCK_PARITY_SHARDS = 16
        const val MAX_DIMENSION = 1_920
        const val MAX_FPS = 60
        const val MAX_REPAIR_WINDOW_MS = 5_000

        /** How a transport ranks a live video packet when a link queue must drop something. */
        const val PRIORITY_PARITY = 0
        const val PRIORITY_MEDIA = 1
        const val PRIORITY_CONTROL = 2

        /** Rank of an encoded packet; anything unreadable counts as media. */
        fun priorityOf(encoded: ByteArray): Int = videoBurstPriorityOf(encoded).toInt()

        /** Whether an encoded packet is a viewer's report, which travels toward the streamer. */
        fun isFeedback(encoded: ByteArray): Boolean = videoBurstIsFeedback(encoded)

        private val random = SecureRandom()

        fun create(streamID: ByteArray, sequence: Int, kind: Kind): VideoBurstPacket? {
            val core = toCorePacketOrNull(streamID, sequence, kind) ?: return null
            if (!videoBurstValidatePacket(core)) return null
            return VideoBurstPacket(streamID.copyOf(), sequence, kind)
        }

        fun decode(data: ByteArray): VideoBurstPacket? = try {
            val decoded = videoBurstDecodePacket(data)
            VideoBurstPacket(
                streamID = decoded.streamId,
                sequence = decoded.sequence.toInt(),
                kind = decoded.kind.toAndroid()
            )
        } catch (_: WireException) {
            null
        }

        fun makeStreamID(): ByteArray = ByteArray(STREAM_ID_SIZE).also(random::nextBytes)

        fun streamIDHex(streamID: ByteArray): String =
            streamID.joinToString("") { byte -> "%02x".format(byte.toInt() and 0xFF) }

        /** Encodes an entries region via `bitchat-core`; the caller guarantees it fits [MAX_ENTRIES_REGION]. */
        fun encodeEntries(entries: List<LiveVideoEntry>): ByteArray {
            val coreEntries = entries.map { entry ->
                requireNotNull(entry.toCoreOrNull()) { "invalid live video entry" }
            }
            return videoBurstEncodeEntries(coreEntries)
        }
    }
}

private fun LiveVideoCodec.toCore(): LiveVideoCodecFfi = when (this) {
    LiveVideoCodec.H264_ANNEX_B -> LiveVideoCodecFfi.H264_ANNEX_B
    LiveVideoCodec.HEVC_ANNEX_B -> LiveVideoCodecFfi.HEVC_ANNEX_B
}

private fun LiveVideoCodecFfi.toAndroid(): LiveVideoCodec = when (this) {
    LiveVideoCodecFfi.H264_ANNEX_B -> LiveVideoCodec.H264_ANNEX_B
    LiveVideoCodecFfi.HEVC_ANNEX_B -> LiveVideoCodec.HEVC_ANNEX_B
}

private fun LiveVideoAudioCodec.toCore(): LiveVideoAudioCodecFfi = when (this) {
    LiveVideoAudioCodec.NONE -> LiveVideoAudioCodecFfi.NONE
    LiveVideoAudioCodec.AAC_LC_16K_MONO -> LiveVideoAudioCodecFfi.AAC_LC16K_MONO
    LiveVideoAudioCodec.OPUS_16K_MONO -> LiveVideoAudioCodecFfi.OPUS16K_MONO
}

private fun LiveVideoAudioCodecFfi.toAndroid(): LiveVideoAudioCodec = when (this) {
    LiveVideoAudioCodecFfi.NONE -> LiveVideoAudioCodec.NONE
    LiveVideoAudioCodecFfi.AAC_LC16K_MONO -> LiveVideoAudioCodec.AAC_LC_16K_MONO
    LiveVideoAudioCodecFfi.OPUS16K_MONO -> LiveVideoAudioCodec.OPUS_16K_MONO
}

private fun LiveVideoTrack.toCore(): LiveVideoTrackFfi = when (this) {
    LiveVideoTrack.VIDEO -> LiveVideoTrackFfi.VIDEO
    LiveVideoTrack.AUDIO -> LiveVideoTrackFfi.AUDIO
}

private fun LiveVideoTrackFfi.toAndroid(): LiveVideoTrack = when (this) {
    LiveVideoTrackFfi.VIDEO -> LiveVideoTrack.VIDEO
    LiveVideoTrackFfi.AUDIO -> LiveVideoTrack.AUDIO
}

private fun LiveVideoEntry.toCoreOrNull(): LiveVideoEntryFfi? {
    if (unitSequence !in 0..0xFFFF || ptsMs !in 0L..0xFFFF_FFFFL ||
        fragmentIndex !in 0..0xFF || fragmentCount !in 0..0xFF ||
        referenceBack !in 0..0xFF
    ) {
        return null
    }
    return LiveVideoEntryFfi(
        track = track.toCore(),
        keyframe = keyframe,
        unitSequence = unitSequence.toUShort(),
        ptsMs = ptsMs.toUInt(),
        fragmentIndex = fragmentIndex.toUByte(),
        fragmentCount = fragmentCount.toUByte(),
        bytes = bytes,
        discardable = discardable,
        referenceBack = referenceBack.toUByte()
    )
}

private fun LiveVideoEntryFfi.toAndroid(): LiveVideoEntry = LiveVideoEntry(
    track = track.toAndroid(),
    keyframe = keyframe,
    unitSequence = unitSequence.toInt(),
    ptsMs = ptsMs.toLong(),
    fragmentIndex = fragmentIndex.toInt(),
    fragmentCount = fragmentCount.toInt(),
    bytes = bytes,
    discardable = discardable,
    referenceBack = referenceBack.toInt()
)

private fun toCorePacketOrNull(
    streamID: ByteArray,
    sequence: Int,
    kind: VideoBurstPacket.Kind
): VideoBurstPacketFfi? {
    if (streamID.size != VideoBurstPacket.STREAM_ID_SIZE || sequence !in 0..0xFFFF) return null
    val coreKind = when (kind) {
        is VideoBurstPacket.Kind.Start -> {
            val c = kind.config
            if (c.width !in 0..0xFFFF || c.height !in 0..0xFFFF || c.fps !in 0..0xFF ||
                c.bitrateKbps !in 0..0xFFFF || c.repairWindowMs !in 0..0xFFFF
            ) return null
            VideoBurstKindFfi.Start(
                LiveVideoConfigFfi(
                    videoCodec = c.videoCodec.toCore(),
                    width = c.width.toUShort(),
                    height = c.height.toUShort(),
                    fps = c.fps.toUByte(),
                    bitrateKbps = c.bitrateKbps.toUShort(),
                    audioCodec = c.audioCodec.toCore(),
                    repairWindowMs = c.repairWindowMs.toUShort()
                )
            )
        }
        is VideoBurstPacket.Kind.Data -> {
            if (kind.block !in 0..0xFFFF || kind.index !in 0..0xFF) return null
            VideoBurstKindFfi.Data(
                block = kind.block.toUShort(),
                index = kind.index.toUByte(),
                entriesRegion = kind.entriesRegion
            )
        }
        is VideoBurstPacket.Kind.Parity -> {
            if (kind.block !in 0..0xFFFF || kind.parityIndex !in 0..0xFF ||
                kind.sourceCount !in 0..0xFF || kind.parityCount !in 0..0xFF
            ) return null
            VideoBurstKindFfi.Parity(
                block = kind.block.toUShort(),
                parityIndex = kind.parityIndex.toUByte(),
                sourceCount = kind.sourceCount.toUByte(),
                parityCount = kind.parityCount.toUByte(),
                symbol = kind.symbol
            )
        }
        is VideoBurstPacket.Kind.End -> {
            if (kind.durationMs !in 0L..0xFFFF_FFFFL || kind.videoUnits !in 0..0xFFFF ||
                kind.audioUnits !in 0..0xFFFF || kind.packets !in 0..0xFFFF
            ) return null
            VideoBurstKindFfi.End(
                durationMs = kind.durationMs.toUInt(),
                videoUnits = kind.videoUnits.toUShort(),
                audioUnits = kind.audioUnits.toUShort(),
                packets = kind.packets.toUShort()
            )
        }
        VideoBurstPacket.Kind.Canceled -> VideoBurstKindFfi.Canceled
        is VideoBurstPacket.Kind.Feedback -> {
            if (kind.queueDelayMs !in 0..0xFFFF || kind.received !in 0..0xFFFF ||
                kind.expected !in 0..0xFFFF
            ) return null
            VideoBurstKindFfi.Feedback(
                needsKeyframe = kind.needsKeyframe,
                queueDelayMs = kind.queueDelayMs.toUShort(),
                received = kind.received.toUShort(),
                expected = kind.expected.toUShort()
            )
        }
    }
    return VideoBurstPacketFfi(
        streamId = streamID,
        sequence = sequence.toUShort(),
        kind = coreKind
    )
}

private fun VideoBurstKindFfi.toAndroid(): VideoBurstPacket.Kind = when (this) {
    is VideoBurstKindFfi.Start -> VideoBurstPacket.Kind.Start(
        LiveVideoConfig(
            videoCodec = config.videoCodec.toAndroid(),
            width = config.width.toInt(),
            height = config.height.toInt(),
            fps = config.fps.toInt(),
            bitrateKbps = config.bitrateKbps.toInt(),
            audioCodec = config.audioCodec.toAndroid(),
            repairWindowMs = config.repairWindowMs.toInt()
        )
    )
    is VideoBurstKindFfi.Data -> VideoBurstPacket.Kind.Data(
        block = block.toInt(),
        index = index.toInt(),
        entriesRegion = entriesRegion
    )
    is VideoBurstKindFfi.Parity -> VideoBurstPacket.Kind.Parity(
        block = block.toInt(),
        parityIndex = parityIndex.toInt(),
        sourceCount = sourceCount.toInt(),
        parityCount = parityCount.toInt(),
        symbol = symbol
    )
    is VideoBurstKindFfi.End -> VideoBurstPacket.Kind.End(
        durationMs = durationMs.toLong(),
        videoUnits = videoUnits.toInt(),
        audioUnits = audioUnits.toInt(),
        packets = packets.toInt()
    )
    VideoBurstKindFfi.Canceled -> VideoBurstPacket.Kind.Canceled
    is VideoBurstKindFfi.Feedback -> VideoBurstPacket.Kind.Feedback(
        needsKeyframe = needsKeyframe,
        queueDelayMs = queueDelayMs.toInt(),
        received = received.toInt(),
        expected = expected.toInt()
    )
}
