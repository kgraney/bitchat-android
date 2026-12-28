package com.bitchat.android.services

import com.bitchat.android.util.dataFromHexString
import com.bitchat.android.util.hexEncodedString
import com.bitchat.core.contactConversationIdForFingerprint as coreContactConversationIdForFingerprint
import com.bitchat.core.contactConversationIdForNoiseKey as coreContactConversationIdForNoiseKey
import com.bitchat.core.contactFingerprintFromConversationId
import com.bitchat.core.contactIsConversationId
import com.bitchat.core.contactIsMeshPeerId
import com.bitchat.core.contactIsNoiseKeyHex
import com.bitchat.core.contactIsNostrAlias
import com.bitchat.core.contactNostrAliasForPubkey
import com.bitchat.core.contactNostrPubkeyHexStrict
import com.bitchat.core.contactNpubFromHex
import com.bitchat.core.contactPeerIdForNoiseKeyHex
import com.bitchat.core.publicKeyFingerprintHex

object ContactIdentityResolver {
    private const val CONTACT_PREFIX = "contact_"

    fun isMeshPeerId(value: String): Boolean = contactIsMeshPeerId(value)

    fun isNoiseKeyHex(value: String): Boolean = contactIsNoiseKeyHex(value)

    fun isNostrAlias(value: String): Boolean = contactIsNostrAlias(value)

    fun noiseKeyHex(noisePublicKey: ByteArray): String = noisePublicKey.hexEncodedString()

    fun fingerprintHex(noisePublicKey: ByteArray): String =
        publicKeyFingerprintHex(noisePublicKey)

    fun contactConversationIdForNoiseKey(noisePublicKey: ByteArray): String =
        coreContactConversationIdForNoiseKey(noisePublicKey)
            ?: (CONTACT_PREFIX + fingerprintHex(noisePublicKey))

    fun contactConversationIdForFingerprint(fingerprint: String): String? =
        coreContactConversationIdForFingerprint(fingerprint)

    fun isContactConversationId(value: String): Boolean =
        contactIsConversationId(value)

    fun fingerprintFromContactConversationId(value: String): String? =
        contactFingerprintFromConversationId(value)

    fun peerIdForNoiseKey(noisePublicKey: ByteArray): String =
        fingerprintHex(noisePublicKey).take(16)

    fun peerIdForNoiseKeyHex(noiseKeyHex: String): String? =
        contactPeerIdForNoiseKeyHex(noiseKeyHex)

    fun bytesFromHex(hex: String): ByteArray? {
        val clean = hex.trim()
        if (clean.length % 2 != 0) return null
        if (!clean.matches(Regex("^[0-9a-fA-F]+$"))) return null
        return clean.dataFromHexString()
    }

    fun nostrPubkeyHex(value: String): String? =
        contactNostrPubkeyHexStrict(value)

    fun npubFromHex(hex: String): String? =
        contactNpubFromHex(hex)

    fun nostrAliasForPubkey(value: String): String? =
        contactNostrAliasForPubkey(value)
}
