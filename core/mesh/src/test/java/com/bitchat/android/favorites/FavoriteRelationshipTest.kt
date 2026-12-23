package com.bitchat.android.favorites

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Date

class FavoriteRelationshipTest {

    @Test
    fun `first inbound favorite creates a received relationship`() {
        val noiseKey = ByteArray(32) { it.toByte() }

        val relationship = null.withPeerFavoritedUs(
            noisePublicKey = noiseKey,
            theyFavoritedUs = true,
            now = Date(123L)
        )

        assertFalse(relationship.isFavorite)
        assertTrue(relationship.theyFavoritedUs)
        assertTrue(relationship.peerNoisePublicKey.contentEquals(noiseKey))
    }

    @Test
    fun `inbound favorite preserves our existing favorite`() {
        val noiseKey = ByteArray(32) { it.toByte() }
        val existing = FavoriteRelationship(
            peerNoisePublicKey = noiseKey,
            peerNostrPublicKey = null,
            peerNickname = "peer",
            isFavorite = true,
            theyFavoritedUs = false,
            favoritedAt = Date(10L),
            lastUpdated = Date(20L)
        )

        val relationship = existing.withPeerFavoritedUs(
            noisePublicKey = noiseKey,
            theyFavoritedUs = true,
            now = Date(30L)
        )

        assertTrue(relationship.isFavorite)
        assertTrue(relationship.theyFavoritedUs)
        assertTrue(relationship.isMutual)
    }

    @Test
    fun `repeated inbound favorite is not a change`() {
        val mutual = relationship(isFavorite = true, theyFavoritedUs = true)

        assertFalse(mutual.changesPeerFavoritedUs(theyFavoritedUs = true))
        assertTrue(mutual.changesPeerFavoritedUs(theyFavoritedUs = false))
    }

    @Test
    fun `unfavorite from an unknown peer is not a change`() {
        assertFalse(null.changesPeerFavoritedUs(theyFavoritedUs = false))
        assertTrue(null.changesPeerFavoritedUs(theyFavoritedUs = true))
    }

    @Test
    fun `favorite notice explains what the peer choice means for us`() {
        val favorited = FavoriteControlMessage(isFavorite = true, npub = null)
        val unfavorited = FavoriteControlMessage(isFavorite = false, npub = null)

        assertEquals(
            "peer favorited you — mutual! You can continue DMs via Nostr when out of mesh.",
            favorited.notice("peer", weFavoriteThem = true)
        )
        assertEquals(
            "peer favorited you — favorite back to continue DMs later.",
            favorited.notice("peer", weFavoriteThem = false)
        )
        assertEquals(
            "peer unfavorited you. DMs over Nostr will pause unless you both favorite again.",
            unfavorited.notice("peer", weFavoriteThem = true)
        )
    }

    private fun relationship(isFavorite: Boolean, theyFavoritedUs: Boolean) = FavoriteRelationship(
        peerNoisePublicKey = ByteArray(32) { it.toByte() },
        peerNostrPublicKey = null,
        peerNickname = "peer",
        isFavorite = isFavorite,
        theyFavoritedUs = theyFavoritedUs,
        favoritedAt = Date(10L),
        lastUpdated = Date(20L)
    )

    @Test
    fun `signed favorite control message fits legacy BLE TLV and FriendInvite codec round-trips`() {
        val kp = com.bitchat.core.nostrGenerateKeypair()
        val pubBytes = ByteArray(32) { idx ->
            kp.publicKeyHex.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
        }
        val npub = com.bitchat.core.nostrEncodeNpub(pubBytes)
        val noiseKey = ByteArray(32) { 0x11 }
        val signingKey = ByteArray(32) { 0x22 }

        val bleSigned = FavoriteControlMessage.encodeSigned(
            nostrPrivateKeyHex = kp.privateKeyHex,
            nostrNpub = npub,
            noisePublicKey = noiseKey,
            signingPublicKey = signingKey
        )!!
        assertEquals(250, bleSigned.toByteArray(Charsets.UTF_8).size)
        val parsed = FavoriteControlMessage.parse(bleSigned)!!
        assertTrue(parsed.isFavorite)
        assertTrue(parsed.hasVerifiedBinding)
        assertEquals(npub, parsed.npub)
        assertTrue(parsed.noisePublicKey!!.contentEquals(noiseKey))

        // Prose starting with "[FAVORITED] " must never be misclassified.
        assertEquals(null, FavoriteControlMessage.parse("[FAVORITED] hello"))

        // FriendInvite URL & QR deep link round-trip via bitchat-core.
        val invite = FriendInviteCodec.createSigned("Alice", noiseKey, signingKey, kp.privateKeyHex)!!
        val url = FriendInviteCodec.toUniversalUrl(invite)!!
        val qr = FriendInviteCodec.toDeepLinkUrl(invite)!!
        val parsedUrl = FriendInviteCodec.parseFromText("Add me: ($url)!")!!
        val parsedQr = FriendInviteCodec.parseFromText(qr)!!
        for (decodedInvite in listOf(parsedUrl, parsedQr)) {
            assertEquals(invite.nickname, decodedInvite.nickname)
            assertEquals(invite.nostrNpub, decodedInvite.nostrNpub)
            assertEquals(invite.nostrPubkeyHex, decodedInvite.nostrPubkeyHex)
            assertTrue(invite.noisePublicKey.contentEquals(decodedInvite.noisePublicKey))
            assertTrue(invite.signingPublicKey.contentEquals(decodedInvite.signingPublicKey))
            assertTrue(invite.bindingSignature.contentEquals(decodedInvite.bindingSignature))
        }

        // NoisePayloadType.NOSTR_ROUTE_EXCHANGE (0x22) round-trips cleanly.
        val routePayload = com.bitchat.android.model.NoisePayload(
            com.bitchat.android.model.NoisePayloadType.NOSTR_ROUTE_EXCHANGE,
            bleSigned.toByteArray(Charsets.UTF_8)
        )
        val decoded = com.bitchat.android.model.NoisePayload.decode(routePayload.encode())!!
        assertEquals(com.bitchat.android.model.NoisePayloadType.NOSTR_ROUTE_EXCHANGE, decoded.type)
    }
}
