package com.bitchat.android.ui.walkie

import com.bitchat.android.mesh.MeshService
import com.bitchat.android.mesh.PeerInfo
import com.bitchat.android.noise.NoiseSession
import com.bitchat.android.services.ContactIdentityResolver
import com.bitchat.android.ui.prepareDirectLiveVoiceSession
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

class DirectLiveVoicePreparationTest {

    private val peerID = "1122334455667788"
    private val noiseKey = ByteArray(32) { (it + 1).toByte() }
    private val contactConversationID = ContactIdentityResolver.contactConversationIdForNoiseKey(noiseKey)

    private fun peerInfo(connected: Boolean) = PeerInfo(
        id = peerID,
        nickname = "alice",
        isConnected = connected,
        isDirectConnection = connected,
        noisePublicKey = noiseKey,
        signingPublicKey = ByteArray(32) { 0x22 },
        isVerifiedNickname = false,
        lastSeen = 1_000L
    )

    @Test
    fun `initiates Noise handshake for connected direct peer without an established session`() {
        val mesh = mock<MeshService>()
        whenever(mesh.getPeerInfo(peerID)).thenReturn(peerInfo(connected = true))
        whenever(mesh.hasEstablishedSession(peerID)).thenReturn(false)
        whenever(mesh.getSessionState(peerID)).thenReturn(NoiseSession.NoiseSessionState.Uninitialized)

        assertTrue(prepareDirectLiveVoiceSession(peerID, mesh))
        verify(mesh).initiateNoiseHandshake(peerID)
    }

    @Test
    fun `skips Noise handshake when session is already established`() {
        val mesh = mock<MeshService>()
        whenever(mesh.getPeerInfo(peerID)).thenReturn(peerInfo(connected = true))
        whenever(mesh.hasEstablishedSession(peerID)).thenReturn(true)

        assertFalse(prepareDirectLiveVoiceSession(peerID, mesh))
        verify(mesh, never()).initiateNoiseHandshake(peerID)
    }

    @Test
    fun `skips Noise handshake when handshake is already in flight`() {
        val mesh = mock<MeshService>()
        whenever(mesh.getPeerInfo(peerID)).thenReturn(peerInfo(connected = true))
        whenever(mesh.hasEstablishedSession(peerID)).thenReturn(false)
        whenever(mesh.getSessionState(peerID)).thenReturn(NoiseSession.NoiseSessionState.Handshaking)

        assertFalse(prepareDirectLiveVoiceSession(peerID, mesh))
        verify(mesh, never()).initiateNoiseHandshake(peerID)
    }

    @Test
    fun `skips Noise handshake when peer is offline`() {
        val mesh = mock<MeshService>()
        whenever(mesh.getPeerInfo(peerID)).thenReturn(peerInfo(connected = false))

        assertFalse(prepareDirectLiveVoiceSession(peerID, mesh))
        verify(mesh, never()).initiateNoiseHandshake(peerID)
    }

    @Test
    fun `resolves contact conversation ID to connected mesh peer before initiating handshake`() {
        val mesh = mock<MeshService>()
        whenever(mesh.getPeerNicknames()).thenReturn(mapOf(peerID to "alice"))
        whenever(mesh.getPeerInfo(peerID)).thenReturn(peerInfo(connected = true))
        whenever(mesh.hasEstablishedSession(peerID)).thenReturn(false)
        whenever(mesh.getSessionState(peerID)).thenReturn(NoiseSession.NoiseSessionState.Uninitialized)

        assertTrue(prepareDirectLiveVoiceSession(contactConversationID, mesh))
        verify(mesh).initiateNoiseHandshake(peerID)
    }
}
