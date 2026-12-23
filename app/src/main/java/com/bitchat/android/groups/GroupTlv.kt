package com.bitchat.android.groups

import com.bitchat.android.util.dataFromHexString
import com.bitchat.core.GroupMember as CoreGroupMember
import com.bitchat.core.GroupTlvField as CoreGroupTlvField
import com.bitchat.core.WireException
import com.bitchat.core.groupDecodeRoster
import com.bitchat.core.groupEncodeRoster
import com.bitchat.core.groupEncodeTlv
import com.bitchat.core.groupParseTlv
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest

internal class GroupTlvValueTooLongException :
    IllegalArgumentException("group TLV value exceeds UInt16")

/** `type(1) ‖ length(2, big endian) ‖ value` fields shared by every group payload via `bitchat-core`. */
internal object GroupTlv {
    class Field(val type: Int, val value: ByteArray)

    fun encode(fields: List<Pair<Int, ByteArray>>): ByteArray = try {
        groupEncodeTlv(fields.map { (type, value) -> CoreGroupTlvField(type.toUByte(), value) })
    } catch (_: WireException) {
        throw GroupTlvValueTooLongException()
    }

    fun parse(data: ByteArray): List<Field>? =
        groupParseTlv(data)?.map { Field(it.fieldType.toInt(), it.value) }

    fun epochData(epoch: Long): ByteArray {
        require(epoch in 0..0xffff_ffffL)
        return uint32(epoch.toInt())
    }

    fun epoch(data: ByteArray): Long? =
        if (data.size == 4) ByteBuffer.wrap(data).int.toLong() and 0xffff_ffffL else null

    fun uint32(value: Int): ByteArray = ByteBuffer.allocate(4).putInt(value).array()

    fun timestampData(timestampMs: Long): ByteArray =
        ByteBuffer.allocate(8).putLong(timestampMs).array()

    /** Values above [Long.MAX_VALUE] come back negative. Callers reject them as out of range. */
    fun timestamp(data: ByteArray): Long? =
        if (data.size == 8) ByteBuffer.wrap(data).long else null

    fun strictUtf8(data: ByteArray): String? = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(data))
            .toString()
    } catch (_: java.nio.charset.CharacterCodingException) {
        null
    }
}

/** `count ‖ (fingerprint(32) ‖ signingKey(32) ‖ nicknameLength ‖ nickname)*` delegated to `bitchat-core`. */
internal object GroupRosterCoding {
    fun encode(members: List<GroupMember>): ByteArray? =
        groupEncodeRoster(members.map { it.toCore() })

    fun decode(data: ByteArray): List<GroupMember>? =
        groupDecodeRoster(data)?.map { GroupMember.fromCore(it) }
}

/** Decodes exactly 32 bytes of hex, or returns null. */
internal fun fixedHex(hex: String?): ByteArray? {
    if (hex == null || hex.length != 64) return null
    return hex.dataFromHexString()?.takeIf { it.size == 32 }
}

internal fun sha256(data: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(data)

internal fun concat(vararg arrays: ByteArray): ByteArray {
    val output = ByteArrayOutputStream(arrays.sumOf(ByteArray::size))
    arrays.forEach(output::write)
    return output.toByteArray()
}
