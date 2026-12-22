package com.bitchat.android.model

import com.bitchat.core.AuthenticatedPeerStatePacket as CoreAuthenticatedPeerStatePacket
import com.bitchat.core.WireException
import com.bitchat.core.decodeAuthenticatedPeerState
import com.bitchat.core.encodeAuthenticatedPeerState

/**
 * Canonical payload carried inside Noise payload type 0x21.
 *
 * Wire format:
 * `[version=0x01][type=0x01][len=1...8][minimal LE capabilities]`
 * `[type=0x02][len=32][Ed25519 public key]`
 *
 * Unknown TLVs are skipped. Both known fields must occur exactly once.
 */
data class AuthenticatedPeerState(
    val capabilities: PeerCapabilities,
    val signingPublicKey: ByteArray
) {
    init {
        require(signingPublicKey.size == SIGNING_PUBLIC_KEY_SIZE) {
            "Ed25519 public key must be 32 bytes"
        }
    }

    fun encode(): ByteArray = encodeAuthenticatedPeerState(
        CoreAuthenticatedPeerStatePacket(
            capabilitiesRaw = capabilities.rawValue.toULong(),
            signingPublicKey = signingPublicKey
        )
    )

    companion object {
        const val VERSION = 0x01
        private const val SIGNING_PUBLIC_KEY_SIZE = 32

        fun decode(data: ByteArray): AuthenticatedPeerState? {
            return try {
                val decoded = decodeAuthenticatedPeerState(data)
                AuthenticatedPeerState(
                    capabilities = PeerCapabilities(decoded.capabilitiesRaw.toLong()),
                    signingPublicKey = decoded.signingPublicKey
                )
            } catch (_: WireException) {
                null
            }
        }
    }

    override fun equals(other: Any?): Boolean =
        this === other ||
            (other is AuthenticatedPeerState &&
                capabilities == other.capabilities &&
                signingPublicKey.contentEquals(other.signingPublicKey))

    override fun hashCode(): Int = 31 * capabilities.hashCode() + signingPublicKey.contentHashCode()
}
