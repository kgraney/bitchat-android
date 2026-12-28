package com.bitchat.android.mesh

import com.bitchat.android.model.IdentityAnnouncement
import com.bitchat.android.model.RoutedPacket
import com.bitchat.android.noise.AuthenticatedNoiseSession
import com.bitchat.android.noise.NoiseDecryptionResult
import com.bitchat.android.noise.NoisePeerIdentity
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.protocol.SpecialRecipients
import com.bitchat.android.services.meshgraph.RoutePlanner
import com.bitchat.android.util.dataFromHexString
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** Hearing from a peer proves that the way to it works. */
@RunWith(RobolectricTestRunner::class)
class MessageHandlerRouteHealthTest {
    private val myPeerID = "1111222233334444"
    private val delegate: MessageHandlerDelegate = mock()
    private val handler = MessageHandler(myPeerID, RuntimeEnvironment.getApplication()).also {
        it.delegate = delegate
        whenever(delegate.verifyEd25519Signature(any(), any(), any())).thenReturn(true)
    }

    /** Without a sign of life by now, the route counts as failed when it is next needed. */
    private fun sendOverRouteTo(peerID: String) =
        RoutePlanner.noteRoutedSend(peerID, System.currentTimeMillis() - 20_000L)

    private fun packet(peerID: String, type: MessageType, recipient: ByteArray, payload: ByteArray) =
        BitchatPacket(
            version = 1u,
            type = type.value,
            senderID = peerID.dataFromHexString()!!,
            recipientID = recipient,
            timestamp = System.currentTimeMillis().toULong(),
            payload = payload,
            signature = ByteArray(64) { 1 },
            ttl = 3u
        )

    @Test
    fun `an encrypted message counts only if it can be decrypted`() = runBlocking {
        assertFalse("decrypted", isSuppressedAfterMessage(ByteArray(32) { 0x21 }, isGenuine = true))
        assertTrue("refused", isSuppressedAfterMessage(ByteArray(32) { 0x23 }, isGenuine = false))
    }

    private suspend fun isSuppressedAfterMessage(key: ByteArray, isGenuine: Boolean): Boolean {
        val peerID = NoisePeerIdentity.derivePeerID(key)!!
        val routed = RoutedPacket(
            packet(peerID, MessageType.NOISE_ENCRYPTED, myPeerID.dataFromHexString()!!, ByteArray(32)),
            peerID
        )
        if (isGenuine) {
            whenever(delegate.decryptFromPeer(any(), eq(peerID))).thenReturn(
                NoiseDecryptionResult(ByteArray(0), AuthenticatedNoiseSession(key, ByteArray(32)))
            )
        }
        sendOverRouteTo(peerID)
        handler.handleNoiseEncrypted(routed)
        return RoutePlanner.isPassivelySuppressed(peerID, System.currentTimeMillis())
    }

    @Test
    fun `a verified announcement counts`() = runBlocking {
        val key = ByteArray(32) { 0x22 }
        val peerID = NoisePeerIdentity.derivePeerID(key)!!
        whenever(
            delegate.updatePeerInfoFromVerifiedAnnouncement(
                any(), any(), any(), any(), any(), anyOrNull(), anyOrNull(), any()
            )
        ).thenReturn(true)
        val payload = IdentityAnnouncement(
            nickname = "peer", noisePublicKey = key, signingPublicKey = ByteArray(32) { 3 }
        ).encode()!!
        sendOverRouteTo(peerID)
        handler.handleAnnounce(
            RoutedPacket(
                packet(peerID, MessageType.ANNOUNCE, SpecialRecipients.BROADCAST, payload), peerID
            )
        )
        assertFalse(RoutePlanner.isPassivelySuppressed(peerID, System.currentTimeMillis()))
    }
}
