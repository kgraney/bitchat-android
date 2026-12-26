package com.bitchat.android.mesh

import com.bitchat.android.crypto.EncryptionService
import com.bitchat.android.identity.SecureIdentityStateManager
import com.bitchat.android.model.RequestSyncPacket
import com.bitchat.android.model.RoutedPacket
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.service.notifications.NotificationManager
import com.bitchat.android.sync.GossipSyncManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.MockedConstruction
import org.mockito.Mockito
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.never
import org.mockito.kotlin.timeout
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** What a neighbour may ask for in its own name, and how a finished Noise session is replaced. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class BluetoothMeshServicePeerSafetyTest {

    private class Mocks(
        val encryption: MockedConstruction<EncryptionService>,
        val connections: MockedConstruction<BluetoothConnectionManager>,
        val processors: MockedConstruction<PacketProcessor>,
        val gossip: MockedConstruction<GossipSyncManager>
    )

    private fun withMesh(test: (BluetoothMeshService, Mocks) -> Unit) {
        val encryption = Mockito.mockConstruction(EncryptionService::class.java) { mock, _ ->
            whenever(mock.getIdentityFingerprint()).thenReturn("0123456789abcdef0123456789abcdef")
            whenever(mock.getStaticPublicKey()).thenReturn(ByteArray(32))
            whenever(mock.getSigningPublicKey()).thenReturn(ByteArray(32))
        }
        val connections = Mockito.mockConstruction(BluetoothConnectionManager::class.java)
        val processors = Mockito.mockConstruction(PacketProcessor::class.java)
        val gossip = Mockito.mockConstruction(GossipSyncManager::class.java)
        val identity = Mockito.mockConstruction(SecureIdentityStateManager::class.java)
        val notifications = Mockito.mockConstruction(NotificationManager::class.java)
        try {
            val mesh = BluetoothMeshService(RuntimeEnvironment.getApplication())
            test(mesh, Mocks(encryption, connections, processors, gossip))
            mesh.dispose()
        } finally {
            listOf(encryption, connections, processors, gossip, identity, notifications)
                .forEach { it.close() }
        }
    }

    private fun request(claimedPeer: String) = RoutedPacket(
        packet = BitchatPacket(
            type = MessageType.REQUEST_SYNC.value,
            ttl = 0u,
            senderID = claimedPeer,
            payload = RequestSyncPacket(p = 7, m = 128, data = byteArrayOf(1)).encode()
        ),
        peerID = claimedPeer,
        relayAddress = ADDRESS,
        ingressLinkID = LINK
    )

    @Test
    fun `a sync request is answered only when it names the neighbour that sent it`() =
        withMesh { _, mocks ->
            val delegate = argumentCaptor<PacketProcessorDelegate>()
            verify(mocks.processors.constructed().single()).delegate = delegate.capture()
            val gossip = mocks.gossip.constructed().single()
            whenever(
                mocks.connections.constructed().single().getObservedPeerForLink(ADDRESS, LINK)
            ).thenReturn(NEIGHBOUR)

            delegate.lastValue.handleRequestSync(request(SOMEONE_ELSE))
            verify(gossip, never()).handleRequestSync(any(), any())

            delegate.lastValue.handleRequestSync(request(NEIGHBOUR))
            verify(gossip).handleRequestSync(eq(NEIGHBOUR), any())
        }

    @Test
    fun `a message that finds its session used up starts a new handshake`() =
        withMesh { mesh, mocks ->
            val encryption = mocks.encryption.constructed().first()
            whenever(encryption.hasEstablishedSession(NEIGHBOUR)).thenReturn(true, false)
            whenever(encryption.encrypt(any(), eq(NEIGHBOUR)))
                .thenThrow(IllegalStateException("session expired"))

            mesh.sendPrivateMessage("hello", NEIGHBOUR, "peer", "message-1")

            verify(encryption, timeout(5_000)).initiateHandshake(NEIGHBOUR, retryOnTimeout = true)
        }

    @Test
    fun `direct live voice frames omit redundant outer signature to stay in 256B bucket while public voice frames stay signed`() =
        withMesh { mesh, mocks ->
            val encryption = mocks.encryption.constructed().first()
            val connections = mocks.connections.constructed().single()
            whenever(encryption.hasEstablishedSession(NEIGHBOUR)).thenReturn(true)
            whenever(encryption.encrypt(any(), eq(NEIGHBOUR))).thenAnswer { invocation ->
                val plaintext = invocation.arguments[0] as ByteArray
                ByteArray(plaintext.size + 16) { 0x5A } // Noise AEAD adds 16-byte Poly1305 tag
            }
            whenever(encryption.signData(any())).thenReturn(ByteArray(64) { 0x33 })

            // Typical 180-byte live AAC voice burst payload (header + ~4 frames)
            val voicePayload = ByteArray(180) { 0x11 }
            mesh.sendVoiceFrame(NEIGHBOUR, voicePayload)
            mesh.sendVoiceFrame(null, voicePayload)

            val captor = argumentCaptor<RoutedPacket>()
            verify(connections, timeout(5_000).times(2)).broadcastPacket(captor.capture())

            val directPacket = captor.allValues.first { it.packet.type == MessageType.NOISE_ENCRYPTED.value }.packet
            assertNull(
                "NOISE_ENCRYPTED live voice frames must omit redundant outer Ed25519 signature (matching iOS)",
                directPacket.signature
            )
            val paddedDirectBytes = directPacket.toBinaryData(padding = true)!!
            assertEquals(
                "Unsigned NOISE_ENCRYPTED voice frame should pad to 256 bytes, not 512",
                256,
                paddedDirectBytes.size
            )

            val publicPacket = captor.allValues.first { it.packet.type == MessageType.VOICE_FRAME.value }.packet
            assertEquals(
                "Public VOICE_FRAME packets must retain 64-byte Ed25519 signature",
                64,
                publicPacket.signature?.size
            )
            assertTrue(publicPacket.toBinaryData(padding = false)!!.size <= 512)
        }

    private companion object {
        const val ADDRESS = "02:00:00:00:00:01"
        const val LINK = "link-1"
        const val NEIGHBOUR = "1111111111111111"
        const val SOMEONE_ELSE = "2222222222222222"
    }
}
