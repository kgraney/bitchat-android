package com.bitchat.android.mesh

import com.bitchat.core.bleShouldPadPacketType

/**
 * iOS-compatible BLE padding policy, delegated to `bitchat-core`.
 *
 * Only Noise frames (`NOISE_HANDSHAKE`, `NOISE_ENCRYPTED`) are padded over BLE.
 */
object BLEPacketPaddingPolicy {
    fun shouldPadForBLE(type: UByte): Boolean = bleShouldPadPacketType(type)
}
