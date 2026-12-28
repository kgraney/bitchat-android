package com.bitchat.android.features.video

import com.bitchat.core.LiveVideoQualityFfi
import com.bitchat.core.LiveVideoQualitySpecFfi
import com.bitchat.core.liveVideoQualityFromName
import com.bitchat.core.liveVideoQualitySpec

/**
 * Sender presets sourced from `bitchat-core`. Dimensions are portrait and multiples of 16 so every
 * hardware encoder accepts them without cropping. Low targets multi-hop Bluetooth; Medium suits
 * one or two BLE hops; High assumes Wi-Fi Aware.
 */
enum class LiveVideoQuality(private val spec: LiveVideoQualitySpecFfi) {
    LOW(liveVideoQualitySpec(LiveVideoQualityFfi.LOW)),
    MEDIUM(liveVideoQualitySpec(LiveVideoQualityFfi.MEDIUM)),
    HIGH(liveVideoQualitySpec(LiveVideoQualityFfi.HIGH)),

    /** Recorded clips: sized so [LiveVideoLimits.MAX_CLIP_DURATION_MS] fits one file transfer. */
    CLIP(liveVideoQualitySpec(LiveVideoQualityFfi.CLIP));

    val width: Int get() = spec.width.toInt()
    val height: Int get() = spec.height.toInt()
    val fps: Int get() = spec.fps.toInt()
    val videoBitrate: Int get() = spec.videoBitrate.toInt()
    val audioBitrate: Int get() = spec.audioBitrate.toInt()
    val keyframeIntervalSeconds: Int get() = spec.keyframeIntervalSeconds.toInt()
    val fec: LiveVideoFecPolicy = LiveVideoFecPolicy(
        parityRatio = spec.fec.parityRatio,
        keyframeParityRatio = spec.fec.keyframeParityRatio,
        maxSourceShards = spec.fec.maxSourceShards.toInt(),
        shardFlushMs = spec.fec.shardFlushMs.toLong(),
        blockWindowMs = spec.fec.blockWindowMs.toLong()
    )

    val isLivePreset: Boolean get() = spec.isLivePreset

    val totalBitrate: Int get() = spec.totalBitrate.toInt()

    companion object {
        fun fromName(value: String?): LiveVideoQuality = when (liveVideoQualityFromName(value)) {
            LiveVideoQualityFfi.LOW -> LOW
            LiveVideoQualityFfi.MEDIUM -> MEDIUM
            LiveVideoQualityFfi.HIGH -> HIGH
            LiveVideoQualityFfi.CLIP -> CLIP
        }
    }
}

object LiveVideoLimits {
    /**
     * Largest video file that fits one mesh file transfer: 256 fragments of at most ~450 B,
     * less the file TLVs, packet header, signature and Noise framing.
     */
    const val MAX_VIDEO_FILE_BYTES: Long = 100L * 1_024

    const val MAX_CLIP_DURATION_MS: Long = 20_000L
    const val MAX_TRANSCODE_SOURCE_MS: Long = 60_000L
}
