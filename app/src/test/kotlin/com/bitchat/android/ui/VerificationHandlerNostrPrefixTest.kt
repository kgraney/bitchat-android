package com.bitchat.android.ui

import android.content.Context
import android.os.Build
import com.bitchat.android.identity.SecureIdentityStateManager
import com.bitchat.android.mesh.MeshService
import com.bitchat.android.mesh.PeerInfo
import com.bitchat.android.noise.NoiseSession
import com.bitchat.android.nostr.GeohashAliasRegistry
import com.bitchat.android.services.ContactIdentityResolver
import com.bitchat.android.services.VerificationService
import com.bitchat.android.util.hexEncodedString
import com.bitchat.core.cryptoBuildVerifyResponse
import com.bitchat.core.cryptoGenerateEd25519Keypair
import com.bitchat.core.cryptoGenerateX25519Keypair
import com.bitchat.core.publicKeyFingerprintHex
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.UUID
import com.bitchat.android.service.notifications.NotificationManager

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.P], manifest = Config.NONE)
class VerificationHandlerNostrPrefixTest {

    private lateinit var scope: CoroutineScope
    private lateinit var state: ChatState
    private lateinit var identityManager: SecureIdentityStateManager

    @Before
    fun setUp() {
        GeohashAliasRegistry.clear()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        state = ChatState(scope)
        val context = RuntimeEnvironment.getApplication()
        val prefs = context.getSharedPreferences(
            "verification-handler-test-${UUID.randomUUID()}",
            Context.MODE_PRIVATE
        )
        identityManager = SecureIdentityStateManager(prefs, testOnly = true)
    }

    @After
    fun tearDown() {
        GeohashAliasRegistry.clear()
        scope.cancel()
    }

    private fun createHandler(noiseKeysByPubkey: Map<String, ByteArray>): VerificationHandler {
        val context = RuntimeEnvironment.getApplication()
        return VerificationHandler(
            context = context,
            scope = scope,
            getMeshService = { mock<MeshService>() },
            identityManager = identityManager,
            state = state,
            notificationManager = mock<NotificationManager>(),
            messageManager = MessageManager(state),
            findNoiseKeyByNostrPubkey = { pubHex -> noiseKeysByPubkey[pubHex.lowercase()] }
        )
    }

    @Test
    fun `multiple aliases pointing to the same pubkey resolve uniquely regardless of hex case`() {
        val pubkey = "deadbeef" + "1".repeat(56)
        val noiseKey = ByteArray(32) { (it + 1).toByte() }
        val expectedFingerprint = ContactIdentityResolver.fingerprintHex(noiseKey)

        GeohashAliasRegistry.put("nostr_deadbeef11111111", pubkey)
        GeohashAliasRegistry.put("temp_alias_same_user", pubkey.uppercase())

        val handler = createHandler(mapOf(pubkey to noiseKey))

        assertEquals(expectedFingerprint, handler.getPeerFingerprintForDisplay("nostr:deadbeef"))
        assertEquals(expectedFingerprint, handler.getPeerFingerprintForDisplay("nostr:${pubkey.uppercase()}"))
    }

    @Test
    fun `ambiguous prefix matching two distinct pubkeys returns null`() {
        val firstPubkey = "cafebabe" + "a".repeat(56)
        val secondPubkey = "cafebabe" + "b".repeat(56)
        val firstNoiseKey = ByteArray(32) { 0x11 }
        val secondNoiseKey = ByteArray(32) { 0x22 }

        GeohashAliasRegistry.put("nostr_cafebabeaaaaaaaa", firstPubkey)
        GeohashAliasRegistry.put("nostr_cafebabebbbbbbbb", secondPubkey)

        val handler = createHandler(
            mapOf(
                firstPubkey to firstNoiseKey,
                secondPubkey to secondNoiseKey
            )
        )

        assertNull(handler.getPeerFingerprintForDisplay("nostr:cafebabe"))
        assertNull(handler.getPeerFingerprintForDisplay("nostr:"))
        assertEquals(
            ContactIdentityResolver.fingerprintHex(firstNoiseKey),
            handler.getPeerFingerprintForDisplay("nostr:$firstPubkey")
        )
    }

    @Test
    fun `somebody without a known name is unknown, never part of their fingerprint`() {
        val handler = createHandler(emptyMap())
        val fingerprint = "ab12cd34".repeat(8)

        assertEquals("Unknown", handler.resolvePeerDisplayNameForFingerprint(fingerprint))
        // Asking twice must not turn a fallback into a remembered name.
        assertEquals("Unknown", handler.resolvePeerDisplayNameForFingerprint(fingerprint))
    }

    @Test
    fun `qr verification rejects active session fingerprint mismatch and enforces 20s timeout`() {
        var nowMs = 1_000_000L
        val peerID = "aabbccdd11223344"
        val noiseKp = cryptoGenerateX25519Keypair()
        val signKp = cryptoGenerateEd25519Keypair()
        val expectedFp = publicKeyFingerprintHex(noiseKp.publicKey)
        val wrongFp = publicKeyFingerprintHex(ByteArray(32) { 0x55 })
        val mesh = mock<MeshService>()
        whenever(mesh.getPeerInfo(peerID)).thenReturn(
            PeerInfo(
                id = peerID,
                nickname = "bob",
                isConnected = true,
                isDirectConnection = true,
                noisePublicKey = noiseKp.publicKey,
                signingPublicKey = signKp.publicKey,
                isVerifiedNickname = true,
                lastSeen = nowMs
            )
        )
        whenever(mesh.getSessionState(peerID)).thenReturn(NoiseSession.NoiseSessionState.Established)
        whenever(mesh.getPeerFingerprint(peerID)).thenReturn(wrongFp)
        state.setConnectedPeers(listOf(peerID))

        val handler = VerificationHandler(
            context = RuntimeEnvironment.getApplication(),
            scope = scope,
            getMeshService = { mesh },
            identityManager = identityManager,
            state = state,
            notificationManager = mock(),
            messageManager = MessageManager(state),
            clockMs = { nowMs }
        )

        val qr = VerificationService.VerificationQR(
            v = 1,
            noiseKeyHex = noiseKp.publicKey.hexEncodedString(),
            signKeyHex = signKp.publicKey.hexEncodedString(),
            npub = null,
            nickname = "bob",
            ts = nowMs / 1000L,
            nonceB64 = "nonce123",
            sigHex = "00".repeat(64)
        )
        assertTrue(handler.beginQRVerification(qr))
        val nonceCaptor = argumentCaptor<ByteArray>()
        verify(mesh).sendVerifyChallenge(eq(peerID), eq(qr.noiseKeyHex), nonceCaptor.capture())

        val validResponse = cryptoBuildVerifyResponse(
            noiseKeyHex = qr.noiseKeyHex,
            nonceA = nonceCaptor.firstValue,
            signingSeed = signKp.privateKey
        )

        // Mismatched live session fingerprint MUST NOT mark either fingerprint verified!
        handler.didReceiveVerifyResponse(peerID, validResponse)
        assertFalse(handler.verifiedFingerprints.value.contains(expectedFp))
        assertFalse(handler.verifiedFingerprints.value.contains(wrongFp))

        // Start a handshake-pending QR verification and verify 20s timeout clears unsent state.
        whenever(mesh.getSessionState(peerID)).thenReturn(NoiseSession.NoiseSessionState.Uninitialized)
        assertTrue(handler.beginQRVerification(qr))
        assertTrue(handler.hasUnsentPendingVerifications.value)
        nowMs += 20_001L
        handler.pruneExpiredVerifications()
        assertFalse(handler.hasUnsentPendingVerifications.value)
        verify(mesh, never()).sendVerifyChallenge(eq(peerID), eq(qr.noiseKeyHex), eq(ByteArray(0)))
    }
}
