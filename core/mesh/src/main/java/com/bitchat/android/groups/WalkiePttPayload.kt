package com.bitchat.android.groups

import com.bitchat.android.util.hexEncodedString
import com.bitchat.core.WalkiePttPayloadFfi
import com.bitchat.core.groupWalkiePttDecode
import com.bitchat.core.groupWalkiePttEncode
import com.bitchat.core.groupWalkiePttFromBurstIdHex

/**
 * Walkie PTT v1 metadata carried in field `0x0E` inside an encrypted group message, 16 bytes on
 * the wire (`version(u8=1) || flags(u8) || burstID(8) || sequence(u16 BE) || durationMs(u32 BE)`),
 * encoded and decoded via shared Rust `bitchat-core`.
 *
 * Only the author's Walkie PTT signature (field `0x0F`) makes this metadata count.
 */
data class WalkiePttPayload(
    val burstID: ByteArray,
    val flags: Int = FLAG_AUTOPLAY_PTT or FLAG_IS_FINAL,
    val sequence: Int = 0,
    val durationMs: Long = 0L
) {
    init {
        require(burstID.size == BURST_ID_LENGTH) {
            "Walkie PTT burstID must be $BURST_ID_LENGTH bytes"
        }
        require((flags and VALID_FLAGS_MASK.inv()) == 0) {
            "Walkie PTT flags contain reserved bits: $flags"
        }
        require(sequence in 0..MAX_UINT16) {
            "Walkie PTT sequence out of range: $sequence"
        }
        require(durationMs in 0L..MAX_UINT32) {
            "Walkie PTT durationMs out of range: $durationMs"
        }
    }

    /** 16 lowercase hex characters representing [burstID]. */
    val burstIDHex: String get() = burstID.hexEncodedString()

    val isAutoplayPtt: Boolean get() = (flags and FLAG_AUTOPLAY_PTT) != 0

    val isFinal: Boolean get() = (flags and FLAG_IS_FINAL) != 0

    internal fun toCore(): WalkiePttPayloadFfi = WalkiePttPayloadFfi(
        burstId = burstID,
        flags = flags.toUByte(),
        sequence = sequence.toUShort(),
        durationMs = durationMs.toUInt()
    )

    fun encode(): ByteArray = requireNotNull(groupWalkiePttEncode(toCore()))

    override fun equals(other: Any?): Boolean =
        this === other ||
            (other is WalkiePttPayload &&
                burstID.contentEquals(other.burstID) &&
                flags == other.flags &&
                sequence == other.sequence &&
                durationMs == other.durationMs)

    override fun hashCode(): Int {
        var result = burstID.contentHashCode()
        result = 31 * result + flags
        result = 31 * result + sequence
        result = 31 * result + durationMs.hashCode()
        return result
    }

    companion object {
        const val WIRE_SIZE = 16
        const val VERSION = 1
        const val FLAG_AUTOPLAY_PTT = 0x01
        const val FLAG_IS_FINAL = 0x02
        const val VALID_FLAGS_MASK = FLAG_AUTOPLAY_PTT or FLAG_IS_FINAL
        const val BURST_ID_LENGTH = 8

        private const val MAX_UINT16 = 0xFFFF
        private const val MAX_UINT32 = 0xFFFF_FFFFL

        internal fun fromCore(core: WalkiePttPayloadFfi): WalkiePttPayload = WalkiePttPayload(
            burstID = core.burstId,
            flags = core.flags.toInt(),
            sequence = core.sequence.toInt(),
            durationMs = core.durationMs.toLong()
        )

        /** Null unless [data] is a valid 16-byte Walkie PTT v1 payload with no reserved flags. */
        fun decode(data: ByteArray): WalkiePttPayload? =
            groupWalkiePttDecode(data)?.let(::fromCore)

        /** Builds a payload from a 16-hex-character burst ID, clamping [durationMs] to u32 range. */
        fun fromBurstIdHex(
            burstIdHex: String,
            durationMs: Long = 0L,
            flags: Int = FLAG_AUTOPLAY_PTT or FLAG_IS_FINAL,
            sequence: Int = 0
        ): WalkiePttPayload? {
            if (flags !in 0..0xFF || sequence !in 0..MAX_UINT16) return null
            return groupWalkiePttFromBurstIdHex(
                burstIdHex = burstIdHex,
                durationMs = durationMs,
                flags = flags.toUByte(),
                sequence = sequence.toUShort()
            )?.let(::fromCore)
        }
    }
}
