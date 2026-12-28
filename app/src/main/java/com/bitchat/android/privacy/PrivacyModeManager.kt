package com.bitchat.android.privacy

import com.bitchat.core.EffectivePrivacyPolicyFfi
import com.bitchat.core.PrivacyModeFfi
import com.bitchat.core.PrivacyUserPreferencesFfi
import com.bitchat.core.privacyEffectivePolicy
import com.bitchat.core.privacyPanicWipeNextMode
import com.bitchat.core.privacyShouldWipeOnTransition
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Shared PRV-1 Privacy Mode (`Everyday` / `Stealth`) controller delegated to `bitchat-core`.
 *
 * Defaults to [PrivacyModeFfi.EVERYDAY]. Entering [PrivacyModeFfi.STEALTH] enforces the
 * Kani-verified Stealth policy matrix (Tor forced, no history persistence, no read receipts,
 * no kind-10050 DM relay list publish, no clearnet geocoding, no bridge/Wi-Fi Aware/auto-fetch).
 */
object PrivacyModeManager {
    private val defaultPrefs = PrivacyUserPreferencesFfi(
        torEnabled = false,
        persistPrivateHistory = true,
        sendReadReceipts = true,
        hideAppSwitcherScreen = false,
        bridgeEnabled = false,
        crewLocationSharingEnabled = true,
        wifiAwareEnabled = true,
        liveVoiceAutoPlayEnabled = true,
    )

    private val _mode = MutableStateFlow(PrivacyModeFfi.EVERYDAY)
    val mode: StateFlow<PrivacyModeFfi> = _mode.asStateFlow()

    val currentMode: PrivacyModeFfi
        get() = _mode.value

    fun effectivePolicy(prefs: PrivacyUserPreferencesFfi = defaultPrefs): EffectivePrivacyPolicyFfi =
        privacyEffectivePolicy(_mode.value, prefs)

    fun currentEffectivePolicy(): EffectivePrivacyPolicyFfi =
        effectivePolicy(defaultPrefs)

    /**
     * Switches the active privacy mode and returns `true` when `bitchat-core` requires a
     * persisted-state wipe for the transition (`Everyday -> Stealth`).
     */
    fun setMode(target: PrivacyModeFfi): Boolean {
        val previous = _mode.value
        val requiresWipe = privacyShouldWipeOnTransition(previous, target)
        _mode.value = target
        return requiresWipe
    }

    /** Preserves Stealth Mode across panic wipes per PRV-1 (`privacyPanicWipeNextMode`). */
    fun onPanicWipe(): PrivacyModeFfi {
        val next = privacyPanicWipeNextMode(_mode.value)
        _mode.value = next
        return next
    }
}
