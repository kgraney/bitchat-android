package com.bitchat.android.protocol

import com.bitchat.android.util.AppConstants
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.Deflater

/**
 * Per-type payload caps at decode: a payload may reach its type's cap and no
 * further, whether it inflates from a few bytes on the wire or arrives
 * uncompressed (as a reassembled fragment stream does), exercised directly
 * against `bitchat-core`'s production [BinaryProtocol.decode].
 */
class PacketPayloadLimitsTest {

    private val senderID = ByteArray(8) { (it + 1).toByte() }
    private val fixedTimestamp = 1709600000000uL

    private val cappedTypes: List<UByte> = listOf(
        MessageType.MESSAGE.value,
        MessageType.FRAGMENT.value,
        MessageType.ANNOUNCE.value,
        MessageType.LEAVE.value,
        MessageType.NOISE_HANDSHAKE.value,
        MessageType.REQUEST_SYNC.value,
        MessageType.VOICE_FRAME.value,
        MessageType.VIDEO_FRAME.value,
        0x04u, // courier envelope (iOS only)
        MessageType.BOARD_POST.value,
        0x25u, // group message (iOS only)
        0x28u, // Nostr carrier (iOS only)
        0x7Fu // unassigned: future types keep a v1 frame's worth
    )

    @Test
    fun `caps match the iOS table`() {
        assertEquals(128 * 1024, PacketPayloadLimits.maxPayloadBytes(MessageType.MESSAGE.value))
        assertEquals(1_280, PacketPayloadLimits.maxPayloadBytes(MessageType.FRAGMENT.value))
        assertEquals(4 * 1024, PacketPayloadLimits.maxPayloadBytes(MessageType.ANNOUNCE.value))
        assertEquals(8 * 1024, PacketPayloadLimits.maxPayloadBytes(MessageType.REQUEST_SYNC.value))
        assertEquals(64 * 1024, PacketPayloadLimits.maxPayloadBytes(0x04u))
        assertEquals(64 * 1024, PacketPayloadLimits.maxPayloadBytes(0x28u))
        assertEquals(4 * 1024, PacketPayloadLimits.maxPayloadBytes(0x26u))
        assertEquals(128 * 1024, PacketPayloadLimits.maxPayloadBytes(0x7Fu))
        assertEquals(32, PacketPayloadLimits.maxDeflateRatio(MessageType.FILE_TRANSFER.value))
        assertEquals(32, PacketPayloadLimits.maxDeflateRatio(MessageType.NOISE_ENCRYPTED.value))
        assertEquals(1032, PacketPayloadLimits.maxDeflateRatio(MessageType.MESSAGE.value))
        assertEquals(1032, PacketPayloadLimits.maxDeflateRatio(0x7Fu))
        // Per-type fragment frame limits match iOS PacketPayloadLimits.maxFrameBytes(forType:)
        assertEquals(1_179_760, PacketPayloadLimits.MAX_FRAMED_FILE_BYTES)
        assertEquals(2_396, PacketPayloadLimits.MAX_FRAME_OVERHEAD_BYTES)
        assertEquals(1_182_156, PacketPayloadLimits.maxFrameBytes(MessageType.FILE_TRANSFER.value))
        assertEquals(1_182_156, PacketPayloadLimits.maxFrameBytes(MessageType.NOISE_ENCRYPTED.value))
        assertEquals(AppConstants.Fragmentation.MAX_FRAGMENT_TOTAL_BYTES, PacketPayloadLimits.maxFrameBytes(MessageType.FILE_TRANSFER.value))
        assertEquals(128 * 1024 + 2_396, PacketPayloadLimits.maxFrameBytes(MessageType.MESSAGE.value))
        assertEquals(128 * 1024 + 2_396, PacketPayloadLimits.maxFrameBytes(MessageType.GROUP_MESSAGE.value))
        assertEquals(64 * 1024 + 2_396, PacketPayloadLimits.maxFrameBytes(0x04u))
        assertEquals(64 * 1024 + 2_396, PacketPayloadLimits.maxFrameBytes(0x28u))
        assertEquals(8 * 1024 + 2_396, PacketPayloadLimits.maxFrameBytes(MessageType.REQUEST_SYNC.value))
        assertEquals(4 * 1024 + 2_396, PacketPayloadLimits.maxFrameBytes(MessageType.ANNOUNCE.value))
        assertEquals(128 * 1024 + 2_396, PacketPayloadLimits.maxFrameBytes(0x7Fu))
    }

    @Test
    fun `media types keep the framed-file ceiling`() {
        val max = AppConstants.Protocol.MAX_PAYLOAD_LENGTH
        assertEquals(max, PacketPayloadLimits.maxPayloadBytes(MessageType.FILE_TRANSFER.value))
        assertEquals(max, PacketPayloadLimits.maxPayloadBytes(MessageType.NOISE_ENCRYPTED.value))
    }

    @Test
    fun `compressed payload inflates to its type cap and no further`() {
        for (type in cappedTypes) {
            val cap = PacketPayloadLimits.maxPayloadBytes(type)
            assertTrue(cap < AppConstants.Protocol.MAX_PAYLOAD_LENGTH)

            val atCapPayload = ByteArray(cap) { (it % 128).toByte() }
            val atCapCompressed = rawDeflate(atCapPayload)
            assertEquals(
                "type $type at cap",
                cap,
                BinaryProtocol.decode(compressedFrame(type, cap, atCapCompressed))?.payload?.size
            )

            val pastCapPayload = ByteArray(cap + 1) { (it % 128).toByte() }
            val pastCapCompressed = rawDeflate(pastCapPayload)
            assertNull(
                "type $type past cap",
                BinaryProtocol.decode(compressedFrame(type, cap + 1, pastCapCompressed))
            )
        }
    }

    @Test
    fun `uncompressed payload reaches its type cap and no further`() {
        for (type in cappedTypes) {
            val cap = PacketPayloadLimits.maxPayloadBytes(type)

            val atCap = BinaryProtocol.decode(uncompressedFrame(type, cap))
            assertNotNull("type $type at cap", atCap)
            assertEquals(cap, atCap!!.payload.size)

            assertNull("type $type past cap", BinaryProtocol.decode(uncompressedFrame(type, cap + 1)))
        }
    }

    @Test
    fun `media payload above every control cap still decodes`() {
        val size = 256 * 1024
        val block = ByteArray(16 * 1024).also { java.util.Random(7L).nextBytes(it) }
        val payload = ByteArray(size) { idx -> block[idx % block.size] }
        val compressed = rawDeflate(payload)
        assertTrue(size <= compressed.size * PacketPayloadLimits.MAX_MEDIA_DEFLATE_RATIO)
        for (type in listOf(MessageType.FILE_TRANSFER.value, MessageType.NOISE_ENCRYPTED.value)) {
            assertEquals(size, BinaryProtocol.decode(uncompressedFrame(type, size))?.payload?.size)
            assertEquals(size, BinaryProtocol.decode(compressedFrame(type, size, compressed))?.payload?.size)
        }
    }

    @Test
    fun `media declared expansion beyond 32 to 1 is rejected`() {
        val payload = ByteArray(16 * 1024) { 0x41 }
        val compressed = rawDeflate(payload)
        assertTrue(payload.size > compressed.size * PacketPayloadLimits.MAX_MEDIA_DEFLATE_RATIO)
        for (type in listOf(MessageType.FILE_TRANSFER.value, MessageType.NOISE_ENCRYPTED.value)) {
            assertNull(
                "type $type past 32x must be rejected",
                BinaryProtocol.decode(compressedFrame(type, payload.size, compressed))
            )
        }
    }

    @Test
    fun `non-media declared expansion beyond the DEFLATE bound is rejected`() {
        val compressed = byteArrayOf(0x03, 0x00)
        val type = MessageType.MESSAGE.value
        val pastBound = compressed.size * PacketPayloadLimits.MAX_DEFLATE_RATIO + 1
        assertNull(BinaryProtocol.decode(compressedFrame(type, pastBound, compressed)))
    }

    private fun rawDeflate(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        return try {
            deflater.setInput(data)
            deflater.finish()
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4_096)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private fun compressedFrame(
        type: UByte,
        originalSize: Int,
        compressed: ByteArray
    ): ByteArray {
        val payloadLength = 4 + compressed.size
        return ByteBuffer.allocate(16 + 8 + payloadLength).apply {
            order(ByteOrder.BIG_ENDIAN)
            put(2.toByte())
            put(type.toByte())
            put(5.toByte())
            putLong(fixedTimestamp.toLong())
            put(BinaryProtocol.Flags.IS_COMPRESSED.toByte())
            putInt(payloadLength)
            put(senderID)
            putInt(originalSize)
            put(compressed)
        }.array()
    }

    private fun uncompressedFrame(type: UByte, payloadSize: Int): ByteArray =
        ByteBuffer.allocate(16 + 8 + payloadSize).apply {
            order(ByteOrder.BIG_ENDIAN)
            put(2.toByte())
            put(type.toByte())
            put(5.toByte())
            putLong(fixedTimestamp.toLong())
            put(0.toByte())
            putInt(payloadSize)
            put(senderID)
            put(ByteArray(payloadSize) { 0x2A })
        }.array()
}
