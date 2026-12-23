package com.bitchat.android.model

import com.bitchat.core.FilePacket
import com.bitchat.core.WireException
import com.bitchat.core.decodeFilePacket
import com.bitchat.core.encodeFilePacket
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * BitchatFilePacket: TLV-encoded file transfer payload for BLE mesh.
 * TLVs:
 *  - 0x01: filename (UTF-8, 2-byte BE length)
 *  - 0x02: file size (4-byte BE UInt32; decoder also accepts legacy 8-byte UInt64)
 *  - 0x03: mime type (UTF-8, 2-byte BE length)
 *  - 0x04: content (4-byte BE length; decoder also accepts split chunks and legacy 2-byte length)
 *
 * Decoding and canonical (<= 1 MiB) encoding delegate to shared Rust `bitchat-core`.
 * A small fallback encoder is kept for Android's legacy > 1 MiB compatibility cap.
 */
data class BitchatFilePacket(
    val fileName: String,
    val fileSize: Long,
    val mimeType: String,
    val content: ByteArray
) {
    fun encode(): ByteArray? {
        if (fileSize < 0L || fileSize > 0xFFFF_FFFFL) return null
        return try {
            if (fileSize <= CANONICAL_MAX_PAYLOAD_BYTES && content.size <= CANONICAL_MAX_PAYLOAD_BYTES) {
                encodeFilePacket(
                    FilePacket(
                        fileName = fileName,
                        fileSize = fileSize.toULong(),
                        mimeType = mimeType,
                        content = content
                    )
                )
            } else {
                encodeLegacyLarge()
            }
        } catch (e: WireException) {
            android.util.Log.e("BitchatFilePacket", "Encoding failed: ${e.message}", e)
            null
        } catch (e: Exception) {
            android.util.Log.e("BitchatFilePacket", "Encoding failed: ${e.message}", e)
            null
        }
    }

    private fun encodeLegacyLarge(): ByteArray? {
        val nameBytes = fileName.toByteArray(Charsets.UTF_8)
        val mimeBytes = mimeType.toByteArray(Charsets.UTF_8)
        if (nameBytes.size > 0xFFFF || mimeBytes.size > 0xFFFF) return null
        val capacity = (1 + 2 + nameBytes.size) + (1 + 2 + 4) + (1 + 2 + mimeBytes.size) + (1 + 4 + content.size)
        val buf = ByteBuffer.allocate(capacity).order(ByteOrder.BIG_ENDIAN)
        buf.put(0x01.toByte())
        buf.putShort(nameBytes.size.toShort())
        buf.put(nameBytes)
        buf.put(0x02.toByte())
        buf.putShort(4)
        buf.putInt(fileSize.toInt())
        buf.put(0x03.toByte())
        buf.putShort(mimeBytes.size.toShort())
        buf.put(mimeBytes)
        buf.put(0x04.toByte())
        buf.putInt(content.size)
        buf.put(content)
        return buf.array()
    }

    companion object {
        private const val CANONICAL_MAX_PAYLOAD_BYTES = 1024 * 1024

        fun decode(data: ByteArray): BitchatFilePacket? {
            return try {
                val decoded = decodeFilePacket(data)
                val name = decoded.fileName ?: return null
                val size = decoded.fileSize?.toLong() ?: decoded.content.size.toLong()
                val mime = decoded.mimeType ?: "application/octet-stream"
                BitchatFilePacket(name, size, mime, decoded.content)
            } catch (e: WireException) {
                android.util.Log.e("BitchatFilePacket", "Decoding failed: ${e.message}", e)
                null
            } catch (e: Exception) {
                android.util.Log.e("BitchatFilePacket", "Decoding failed: ${e.message}", e)
                null
            }
        }
    }
}
