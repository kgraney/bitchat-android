package com.bitchat.android.privacy

import com.bitchat.core.PrivacyModeFfi
import com.bitchat.core.PrivacyUserPreferencesFfi
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PrivacyModeManagerTest {

    @After
    fun tearDown() {
        PrivacyModeManager.setMode(PrivacyModeFfi.EVERYDAY)
    }

    @Test
    fun `stealth mode enforces Kani-verified PRV-1 overrides and persists across panic wipe`() {
        val permissivePrefs = PrivacyUserPreferencesFfi(
            torEnabled = false,
            persistPrivateHistory = true,
            sendReadReceipts = true,
            hideAppSwitcherScreen = false,
            bridgeEnabled = true,
            crewLocationSharingEnabled = true,
            wifiAwareEnabled = true,
            liveVoiceAutoPlayEnabled = true,
        )

        assertEquals(PrivacyModeFfi.EVERYDAY, PrivacyModeManager.currentMode)
        val everyday = PrivacyModeManager.effectivePolicy(permissivePrefs)
        assertFalse(everyday.forceTor)
        assertTrue(everyday.persistPrivateHistory)
        assertTrue(everyday.allowDmRelayListPublish)
        assertTrue(everyday.allowClearnetGeocoding)

        assertTrue("Everyday -> Stealth must require wipe", PrivacyModeManager.setMode(PrivacyModeFfi.STEALTH))
        assertFalse("Stealth -> Stealth must not require wipe", PrivacyModeManager.setMode(PrivacyModeFfi.STEALTH))

        val stealth = PrivacyModeManager.effectivePolicy(permissivePrefs)
        assertTrue(stealth.forceTor)
        assertTrue(stealth.torEnabled)
        assertFalse(stealth.persistPrivateHistory)
        assertFalse(stealth.sendReadReceipts)
        assertFalse(stealth.allowDmRelayListPublish)
        assertFalse(stealth.allowNostrRouteExchange)
        assertFalse(stealth.allowBridge)
        assertFalse(stealth.allowClearnetGeocoding)
        assertFalse(stealth.allowCrewLocationSharing)
        assertFalse(stealth.allowWifiBulkOrTriband)
        assertTrue(stealth.hideNotificationPreviews)
        assertFalse(stealth.allowNearbyNotifications)
        assertTrue(stealth.hideAppSwitcherScreen)
        assertTrue(stealth.disableKeyboardLearning)
        assertFalse(stealth.allowLiveVoiceAutoPlay)
        assertFalse(stealth.allowRemoteMediaAutoFetch)
        assertTrue(stealth.tripleTapPanicArmed)

        assertEquals(PrivacyModeFfi.STEALTH, PrivacyModeManager.onPanicWipe())
        assertFalse("Stealth -> Everyday has no persisted history to wipe", PrivacyModeManager.setMode(PrivacyModeFfi.EVERYDAY))
        assertEquals(PrivacyModeFfi.EVERYDAY, PrivacyModeManager.onPanicWipe())
    }
}
