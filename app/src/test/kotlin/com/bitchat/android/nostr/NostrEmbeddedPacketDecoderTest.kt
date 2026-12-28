package com.bitchat.android.nostr

import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.protocol.PacketPayloadLimits
import com.bitchat.core.NostrException
import com.bitchat.core.nostrDecodeEmbeddedBitchat
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.ByteBuffer
import java.util.Base64

class NostrEmbeddedPacketDecoderTest {

    @Test
    fun `rejects missing prefix and oversized encodings`() {
        assertThrows(NostrException::class.java) {
            nostrDecodeEmbeddedBitchat("not-prefixed")
        }
        val oversizedEncoding = "bitchat1:" + "A".repeat(2_000_000)
        assertThrows(NostrException::class.java) {
            nostrDecodeEmbeddedBitchat(oversizedEncoding)
        }
    }

    @Test
    fun `maximum canonical payload retains room for wire framing`() {
        val payload = ByteArray(PacketPayloadLimits.MAX_FRAMED_FILE_BYTES) { it.toByte() }
        val packet = BitchatPacket(
            version = 2u,
            type = MessageType.NOISE_ENCRYPTED.value,
            senderID = ByteArray(8) { 1 },
            recipientID = ByteArray(8) { 2 },
            timestamp = 1u,
            payload = payload,
            ttl = 7u,
            route = List(4) { ByteArray(8) { 3 } },
            signature = ByteArray(64) { 4 }
        )
        val wire = requireNotNull(packet.toBinaryData())
        val encoded = "bitchat1:" + Base64.getUrlEncoder().withoutPadding().encodeToString(wire)
        val decoded = nostrDecodeEmbeddedBitchat(encoded)
        assertArrayEquals(payload, decoded.payload)
    }

    @Test
    fun `framing allowance does not raise the parser payload limit`() {
        val size = PacketPayloadLimits.MAX_FRAMED_FILE_BYTES + 1
        // Independent uncompressed v2 frame exceeding the canonical framed payload limit.
        val wire = ByteBuffer.allocate(16 + 8 + size)
            .put(2).put(MessageType.NOISE_ENCRYPTED.value.toByte()).put(7)
            .putLong(1L).put(0).putInt(size).put(ByteArray(8) { 1 })
            .put(ByteArray(size)).array()
        val encoded = "bitchat1:" + Base64.getUrlEncoder().withoutPadding().encodeToString(wire)
        assertThrows(NostrException::class.java) {
            nostrDecodeEmbeddedBitchat(encoded)
        }
    }
}
