package com.bitchat.android.nostr

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import com.bitchat.android.identity.SecureIdentityStateManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class NostrIdentityWipeRobolectricTest {

    private val app: Application = ApplicationProvider.getApplicationContext()

    @Test
    fun `clearAllAssociations wipes independent storage and cache and derives fresh identities`() {
        NostrIdentityBridge.clearAllAssociations(app)
        try {
            val secure = SecureIdentityStateManager(app)
            assertNull(NostrIdentityBridge.getCachedIdentity("u4pruydq"))

            val beforeAccount = NostrIdentityBridge.getCurrentNostrIdentity(app)!!
            val beforeGeo = NostrIdentityBridge.deriveIdentity("u4pruydq", app)
            assertEquals(beforeGeo, NostrIdentityBridge.getCachedIdentity("u4pruydq"))

            // Verify persisted directly in independent SecureIdentityStateManager storage
            assertEquals(beforeAccount.privateKeyHex, secure.getSecureValue("nostr_private_key"))
            assertNotNull(secure.getSecureValue("nostr_device_seed"))

            assertTrue(NostrIdentityBridge.clearAllAssociations(app))

            // Both independent storage and lock-free cache must be cleared immediately
            assertNull(secure.getSecureValue("nostr_private_key"))
            assertNull(secure.getSecureValue("nostr_device_seed"))
            assertNull(NostrIdentityBridge.getCachedIdentity("u4pruydq"))

            val afterAccount = NostrIdentityBridge.getCurrentNostrIdentity(app)!!
            val afterGeo = NostrIdentityBridge.deriveIdentity("u4pruydq", app)
            assertNotEquals(beforeAccount.privateKeyHex, afterAccount.privateKeyHex)
            assertNotEquals(beforeGeo.privateKeyHex, afterGeo.privateKeyHex)
            assertEquals(afterAccount.privateKeyHex, secure.getSecureValue("nostr_private_key"))
        } finally {
            NostrIdentityBridge.clearAllAssociations(app)
        }
    }

    @Test
    fun `geohash and bridge identity derivation matches bitchat-core and separates domains`() {
        NostrIdentityBridge.clearAllAssociations(app)
        try {
            val lower = NostrIdentityBridge.deriveIdentity("u4pruy", app)
            val upper = NostrIdentityBridge.deriveIdentity("U4PRUY", app)
            assertEquals(lower.privateKeyHex, upper.privateKeyHex)
            assertEquals(lower.publicKeyHex, upper.publicKeyHex)
            assertEquals(lower.npub, upper.npub)

            val bridge = NostrIdentityBridge.deriveBridgeIdentity("U4PRUY", app)
            assertNotEquals(lower.privateKeyHex, bridge.privateKeyHex)
            assertNotEquals(lower.publicKeyHex, bridge.publicKeyHex)

            val bridgeExplicit = NostrIdentityBridge.deriveIdentity("bridge|u4pruy", app)
            assertEquals(bridge.privateKeyHex, bridgeExplicit.privateKeyHex)
        } finally {
            NostrIdentityBridge.clearAllAssociations(app)
        }
    }

    @Test
    fun `a key that cannot be read is neither replaced nor overwritten`() {
        val saved = mutableListOf<String>()

        assertNull(
            NostrIdentityBridge.loadOrCreateAccountIdentity(
                load = { throw SecurityException("synthetic keystore failure") },
                save = saved::add
            )
        )
        assertNull(NostrIdentityBridge.loadOrCreateAccountIdentity({ "damaged" }, saved::add))
        assertTrue(saved.isEmpty())

        val created = NostrIdentityBridge.loadOrCreateAccountIdentity({ null }, saved::add)
        assertEquals(listOf(created!!.privateKeyHex), saved)
    }
}
