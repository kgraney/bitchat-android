package com.bitchat.android.features.video

import com.bitchat.core.LiveVideoCodecFfi
import com.bitchat.core.hevcNalType
import com.bitchat.core.liveVideoBitstreamHasParameterSets
import com.bitchat.core.liveVideoBitstreamIsDiscardable
import com.bitchat.core.liveVideoBitstreamMime
import com.bitchat.core.liveVideoBitstreamParameterSets
import com.bitchat.core.liveVideoBitstreamWithoutFiller
import com.bitchat.core.liveVideoBitstreamWithoutParameterSets

/**
 * What the live video path needs to know about an Annex B access unit, for either codec,
 * delegated to `bitchat-core`.
 */
object LiveVideoBitstream {
    const val MIME_H264 = "video/avc"
    const val MIME_HEVC = "video/hevc"

    fun mime(codec: LiveVideoCodec): String = liveVideoBitstreamMime(codec.toCoreCodec())

    fun hevcType(nal: ByteArray): Int = hevcNalType(nal)

    /**
     * MediaFormat codec-specific data from a keyframe: `csd-0`, `csd-1` (SPS, PPS) for H.264;
     * one `csd-0` holding VPS, SPS and PPS for HEVC. Null when the unit carries no full set.
     */
    fun parameterSets(codec: LiveVideoCodec, accessUnit: ByteArray): List<ByteArray>? =
        liveVideoBitstreamParameterSets(codec.toCoreCodec(), accessUnit)

    fun hasParameterSets(codec: LiveVideoCodec, accessUnit: ByteArray): Boolean =
        liveVideoBitstreamHasParameterSets(codec.toCoreCodec(), accessUnit)

    /** Access unit with parameter sets and delimiters removed, for MP4 where csd carries them. */
    fun withoutParameterSets(codec: LiveVideoCodec, accessUnit: ByteArray): ByteArray =
        liveVideoBitstreamWithoutParameterSets(codec.toCoreCodec(), accessUnit)

    /** Drops filler NAL units, which some CBR encoders emit to pad the bitrate; pure airtime cost. */
    fun withoutFiller(codec: LiveVideoCodec, accessUnit: ByteArray): ByteArray =
        liveVideoBitstreamWithoutFiller(codec.toCoreCodec(), accessUnit)

    /**
     * True when no later picture is predicted from this one, so losing it costs one picture.
     */
    fun isDiscardable(codec: LiveVideoCodec, accessUnit: ByteArray): Boolean =
        liveVideoBitstreamIsDiscardable(codec.toCoreCodec(), accessUnit)
}

internal fun LiveVideoCodec.toCoreCodec(): LiveVideoCodecFfi = when (this) {
    LiveVideoCodec.H264_ANNEX_B -> LiveVideoCodecFfi.H264_ANNEX_B
    LiveVideoCodec.HEVC_ANNEX_B -> LiveVideoCodecFfi.HEVC_ANNEX_B
}
