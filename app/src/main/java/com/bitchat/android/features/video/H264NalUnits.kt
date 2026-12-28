package com.bitchat.android.features.video

import com.bitchat.core.LiveVideoCodecFfi
import com.bitchat.core.h264NalContainsType
import com.bitchat.core.h264NalJoin
import com.bitchat.core.h264NalSplit
import com.bitchat.core.h264NalType
import com.bitchat.core.liveVideoBitstreamParameterSets
import com.bitchat.core.liveVideoBitstreamWithoutFiller
import com.bitchat.core.liveVideoBitstreamWithoutParameterSets

/** Minimal Annex B helpers, delegated to `bitchat-core`. */
object H264NalUnits {
    const val TYPE_IDR = 5
    const val TYPE_SPS = 7
    const val TYPE_PPS = 8
    const val TYPE_AUD = 9
    const val TYPE_FILLER = 12

    /** NAL units (without start codes) in an Annex B buffer. */
    fun split(data: ByteArray): List<ByteArray> = h264NalSplit(data)

    fun type(nal: ByteArray): Int = h264NalType(nal)

    fun join(nals: List<ByteArray>): ByteArray = h264NalJoin(nals)

    fun containsType(data: ByteArray, type: Int): Boolean =
        type in 0..0xFF && h264NalContainsType(data, type.toUByte())

    /** SPS and PPS (each with a start code) as MediaFormat `csd-0` / `csd-1`, or null. */
    fun parameterSets(data: ByteArray): Pair<ByteArray, ByteArray>? =
        liveVideoBitstreamParameterSets(LiveVideoCodecFfi.H264_ANNEX_B, data)
            ?.takeIf { it.size == 2 }
            ?.let { it[0] to it[1] }

    /** Drops filler NAL units, which some CBR encoders emit to pad the bitrate; pure airtime cost. */
    fun withoutFiller(data: ByteArray): ByteArray =
        liveVideoBitstreamWithoutFiller(LiveVideoCodecFfi.H264_ANNEX_B, data)

    /** Access unit with SPS, PPS and AUD removed, for muxing into MP4 where csd carries them. */
    fun withoutParameterSets(data: ByteArray): ByteArray =
        liveVideoBitstreamWithoutParameterSets(LiveVideoCodecFfi.H264_ANNEX_B, data)
}
