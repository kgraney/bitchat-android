package com.bitchat.android.mesh

import com.bitchat.android.crypto.EncryptionService
import com.bitchat.android.identity.SecureIdentityStateManager
import com.bitchat.android.model.RequestSyncPacket
import com.bitchat.android.model.RoutedPacket
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.service.notifications.NotificationManager
import com.bitchat.android.sync.GossipSyncManager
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

    private companion object {
        const val ADDRESS = "02:00:00:00:00:01"
        const val LINK = "link-1"
        const val NEIGHBOUR = "1111111111111111"
        const val SOMEONE_ELSE = "2222222222222222"
    }
}
