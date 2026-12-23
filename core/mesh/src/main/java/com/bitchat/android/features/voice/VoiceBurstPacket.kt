package com.bitchat.android.features.voice

import com.bitchat.android.util.toHexString
import com.bitchat.core.VoiceBurstCodec as CoreVoiceBurstCodec
import com.bitchat.core.VoiceBurstKind as CoreVoiceBurstKind
import com.bitchat.core.VoiceBurstPacket as CoreVoiceBurstPacket
import com.bitchat.core.VoiceBurstPacketizer as CoreVoiceBurstPacketizer
import com.bitchat.core.WireException
import com.bitchat.core.adtsFrameAac16kMono
import com.bitchat.core.decodeVoiceBurstPacket
import com.bitchat.core.encodeVoiceBurstPacket
import java.security.SecureRandom

/** iOS-compatible codec identifier carried by a live push-to-talk START packet. */
enum class VoiceBurstCodec(val value: UByte) {
    AAC_LC_16K_MONO(0x01u);

    internal fun toCore(): CoreVoiceBurstCodec = when (this) {
        AAC_LC_16K_MONO -> CoreVoiceBurstCodec.AAC_LC16K_MONO
    }

    companion object {
        fun fromValue(value: UByte): VoiceBurstCodec? = entries.firstOrNull { it.value == value }

        internal fun fromCore(codec: CoreVoiceBurstCodec): VoiceBurstCodec = when (codec) {
            CoreVoiceBurstCodec.AAC_LC16K_MONO -> AAC_LC_16K_MONO
        }
    }
}

/**
 * One live push-to-talk packet, encoded and decoded via `bitchat-core`.
 *
 * Wire format (shared with iOS):
 * `[burstID: 8][seq: UInt16 BE][flags: UInt8][groupID: 16, group bursts only][payload...]`.
 */
class VoiceBurstPacket private constructor(
    val burstID: ByteArray,
    val sequence: Int,
    val kind: Kind,
    /** The private group this burst is spoken into, or null for a direct or `#mesh` burst. */
    val groupID: ByteArray?
) {
    sealed interface Kind {
        data class Start(val codec: VoiceBurstCodec) : Kind
        class Frames(val frames: List<ByteArray>) : Kind {
            override fun equals(other: Any?): Boolean =
                other is Frames && frames.size == other.frames.size &&
                    frames.indices.all { frames[it].contentEquals(other.frames[it]) }

            override fun hashCode(): Int = frames.fold(1) { acc, frame -> 31 * acc + frame.contentHashCode() }
        }
        data class End(val totalDataPackets: Int, val durationMs: Long) : Kind
        data object Canceled : Kind
    }

    fun encode(): ByteArray {
        val coreKind = when (val packetKind = kind) {
            is Kind.Start -> CoreVoiceBurstKind.Start(packetKind.codec.toCore())
            is Kind.Frames -> CoreVoiceBurstKind.Frames(packetKind.frames)
            is Kind.End -> CoreVoiceBurstKind.End(
                totalDataPackets = packetKind.totalDataPackets.toUShort(),
                durationMs = packetKind.durationMs.toUInt()
            )
            Kind.Canceled -> CoreVoiceBurstKind.Canceled
        }
        return encodeVoiceBurstPacket(
            CoreVoiceBurstPacket(
                burstId = burstID,
                sequence = sequence.toUShort(),
                kind = coreKind,
                groupId = groupID
            )
        )
    }

    companion object {
        const val BURST_ID_SIZE = 8
        const val HEADER_SIZE = BURST_ID_SIZE + 2 + 1
        const val GROUP_ID_SIZE = 16
        const val MAX_FRAMES_PER_PACKET = 8
        const val MAX_CONTENT_BYTES = 210
        private val random = SecureRandom()

        /** Bytes before the payload. */
        fun headerSize(groupID: ByteArray?): Int =
            if (groupID == null) HEADER_SIZE else HEADER_SIZE + GROUP_ID_SIZE

        fun create(
            burstID: ByteArray,
            sequence: Int,
            kind: Kind,
            groupID: ByteArray? = null
        ): VoiceBurstPacket? {
            if (burstID.size != BURST_ID_SIZE || sequence !in 0..0xFFFF) return null
            if (groupID != null && groupID.size != GROUP_ID_SIZE) return null
            when (kind) {
                is Kind.Frames -> if (
                    kind.frames.isEmpty() ||
                    kind.frames.size > MAX_FRAMES_PER_PACKET ||
                    kind.frames.any { it.isEmpty() || it.size > 0xFFFF }
                ) return null
                is Kind.End -> if (
                    kind.totalDataPackets !in 0..0xFFFF ||
                    kind.durationMs !in 0..0xFFFF_FFFFL
                ) return null
                else -> Unit
            }
            return VoiceBurstPacket(burstID.copyOf(), sequence, kind, groupID?.copyOf())
        }

        fun decode(data: ByteArray): VoiceBurstPacket? = try {
            val core = decodeVoiceBurstPacket(data)
            val kind = when (val k = core.kind) {
                is CoreVoiceBurstKind.Start -> Kind.Start(VoiceBurstCodec.fromCore(k.codec))
                is CoreVoiceBurstKind.Frames -> Kind.Frames(k.frames)
                is CoreVoiceBurstKind.End -> Kind.End(
                    totalDataPackets = k.totalDataPackets.toInt(),
                    durationMs = k.durationMs.toLong()
                )
                CoreVoiceBurstKind.Canceled -> Kind.Canceled
            }
            create(core.burstId, core.sequence.toInt(), kind, core.groupId)
        } catch (_: WireException) {
            null
        }

        fun makeBurstID(): ByteArray = ByteArray(BURST_ID_SIZE).also(random::nextBytes)

        fun burstIDHex(burstID: ByteArray): String =
            burstID.toHexString()
    }
}

/** Greedy packetizer constrained so one Noise-wrapped frame stays out of fragmentation. */
class VoiceBurstPacketizer(
    val burstID: ByteArray,
    private val budget: Int = VoiceBurstPacket.MAX_CONTENT_BYTES,
    private val groupID: ByteArray? = null
) {
    private val core = CoreVoiceBurstPacketizer(
        burstId = burstID,
        budget = budget.coerceAtLeast(0).toUInt(),
        groupId = groupID
    )

    val nextSequence: Int
        get() = core.nextSequence().toInt()
    val dataPacketCount: Int
        get() = core.dataPacketCount().toInt()
    val droppedFrameCount: Int
        get() = core.droppedFrameCount().toInt()

    fun add(frame: ByteArray): List<ByteArray> = core.addFrame(frame)

    fun flush(): List<ByteArray> = core.flush()
}

/** Adds a seven-byte ADTS header to an ADTS-less AAC-LC/16 kHz/mono access unit. */
object AdtsFramer {
    fun frame(payload: ByteArray): ByteArray = try {
        adtsFrameAac16kMono(payload)
    } catch (error: WireException) {
        throw IllegalArgumentException("AAC frame is too large for ADTS", error)
    }
}
