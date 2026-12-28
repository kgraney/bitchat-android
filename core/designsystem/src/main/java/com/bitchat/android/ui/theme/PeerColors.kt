package com.bitchat.android.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.ui.graphics.Color
import com.bitchat.android.ui.PeerIdentity

/**
 * Theme-specific chroma applied after a peer's stable hue is derived.
 *
 * Hue stays identity-stable across themes (and byte-identical to iOS via `bitchat-core`). Only
 * saturation and value change so peer labels remain readable on each background.
 */
@Immutable
data class PeerColorStyle(
    val saturation: Float,
    val value: Float,
) {
    companion object {
        /** Soft pastels that stay bright enough on near-black chat surfaces. */
        val Dark = PeerColorStyle(saturation = 0.55f, value = 0.82f)

        /** Deeper, less saturated tones that stay readable on near-white surfaces. */
        val Light = PeerColorStyle(saturation = 0.70f, value = 0.42f)
    }
}

/**
 * The single identity-to-color boundary used by chat, people sheets, and mentions.
 *
 * Hue derivation (djb2 + orange avoidance) is delegated to `bitchat-core`.
 */
fun colorForPeer(identity: PeerIdentity, style: PeerColorStyle): Color = Color.hsv(
    hue = identity.hueDegrees,
    saturation = style.saturation,
    value = style.value
)

fun colorForPeer(identity: PeerIdentity, palette: BitchatPalette): Color =
    colorForPeer(identity, palette.peerColors)
