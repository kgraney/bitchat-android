package com.bitchat.android.model

import com.bitchat.android.sync.SyncDefaults
import com.bitchat.android.sync.SyncTypeFlags
import com.bitchat.core.RequestSyncPacket as CoreRequestSyncPacket
import com.bitchat.core.WireException
import com.bitchat.core.decodeRequestSync
import com.bitchat.core.encodeRequestSync

/**
 * REQUEST_SYNC payload using GCS (Golomb-Coded Set) parameters backed by `bitchat-core`.
 * TLV (type, length16, value), types:
 *  - 0x01: P (uint8) — Golomb-Rice parameter (1..GCSFilter.MAX_P)
 *  - 0x02: M (uint32, big-endian) — hash range (N * 2^P)
 *  - 0x03: data (opaque) — GR bitstream bytes
 *  - 0x04: types (little-endian bitfield) — requested MessageType flags
 *  - 0x05: sinceTimestamp (uint64, big-endian ms) — oldest non-announce packet covered by filter
 *  - 0x06: fragmentIdFilter (UTF-8 comma-separated 16-hex 8-byte fragment IDs) — targeted fragment resync
 */
data class RequestSyncPacket(
    val p: Int,
    val m: Long,
    val data: ByteArray,
    val types: SyncTypeFlags? = null,
    val sinceTimestamp: ULong? = null,
    val fragmentIdFilter: String? = null
) {
    fun encode(): ByteArray {
        val m32 = m.coerceIn(0L, 0xffff_ffffL).toUInt()
        return encodeRequestSync(
            CoreRequestSyncPacket(
                p = p.toUByte(),
                m = m32,
                data = data,
                typesRaw = types?.takeIf { it.rawValue != 0L }?.rawValue?.toULong(),
                sinceTimestamp = sinceTimestamp,
                fragmentIdFilter = fragmentIdFilter
            )
        )
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RequestSyncPacket) return false
        return p == other.p &&
            m == other.m &&
            data.contentEquals(other.data) &&
            types == other.types &&
            sinceTimestamp == other.sinceTimestamp &&
            fragmentIdFilter == other.fragmentIdFilter
    }

    override fun hashCode(): Int {
        var result = p
        result = 31 * result + m.hashCode()
        result = 31 * result + data.contentHashCode()
        result = 31 * result + (types?.hashCode() ?: 0)
        result = 31 * result + (sinceTimestamp?.hashCode() ?: 0)
        result = 31 * result + (fragmentIdFilter?.hashCode() ?: 0)
        return result
    }

    companion object {
        // Receiver-side safety limit (configurable constant)
        const val MAX_ACCEPT_FILTER_BYTES: Int = SyncDefaults.MAX_ACCEPT_FILTER_BYTES

        fun decode(data: ByteArray): RequestSyncPacket? {
            return try {
                val decoded = decodeRequestSync(data)
                RequestSyncPacket(
                    p = decoded.p.toInt(),
                    m = decoded.m.toLong(),
                    data = decoded.data,
                    types = decoded.typesRaw?.let { SyncTypeFlags.fromRawValue(it.toLong()) },
                    sinceTimestamp = decoded.sinceTimestamp,
                    fragmentIdFilter = decoded.fragmentIdFilter
                )
            } catch (_: WireException) {
                null
            }
        }
    }
}
