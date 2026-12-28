package com.bitchat.android.nostr

import com.bitchat.core.nostrNip44ConversationKey
import com.bitchat.core.nostrNip44Encrypt
import com.google.gson.Gson
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NostrProtocolTest {
    private val gson = Gson()

    @Test
    fun decryptPrivateMessage_acceptsAuthenticatedLegacySeal() {
        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val giftWrap = NostrProtocol.createPrivateMessage(
            content = "bitchat1:test",
            recipientPubkey = recipient.publicKeyHex,
            senderIdentity = sender
        ).single()

        assertTrue(giftWrap.content.startsWith("v2:"))
        val detailed = NostrProtocol.decryptPrivateMessageDetailed(giftWrap, recipient)
        assertNotNull(detailed)
        assertEquals("bitchat1:test", detailed!!.content)
        assertEquals(sender.publicKeyHex, detailed.senderPubkey)
        assertEquals(NostrProtocol.EnvelopeFormat.LEGACY_V2, detailed.format)
        assertEquals(64, detailed.rumorId.length)

        val decrypted = NostrProtocol.decryptPrivateMessage(giftWrap, recipient)
        assertEquals("bitchat1:test", decrypted?.first)
        assertEquals(sender.publicKeyHex, decrypted?.second)
    }

    @Test
    fun decryptPrivateMessage_acceptsStandardNip17Nip44v2Envelope() {
        val alice = NostrIdentity.generate()
        val bob = NostrIdentity.generate()
        val body = "Hello from a standard NIP-17 client! " + "\uD83C\uDF10".repeat(40)
        val fixedCreatedAt = 1_700_000_123

        val giftWrap = NostrProtocol.createNip17PrivateMessage(
            content = body,
            recipientPubkey = bob.publicKeyHex,
            senderIdentity = alice,
            rumorCreatedAt = fixedCreatedAt
        )

        assertFalse(giftWrap.content.startsWith("v2:"))
        assertTrue(isLikelyNip44v2Payload(giftWrap.content))
        assertTrue(NostrProtocol.isGiftWrapAddressed(giftWrap, bob.publicKeyHex))
        assertFalse(NostrProtocol.isGiftWrapAddressed(giftWrap, alice.publicKeyHex))

        val decrypted = NostrProtocol.decryptPrivateMessageDetailed(giftWrap, bob)
        assertNotNull(decrypted)
        assertEquals(body, decrypted!!.content)
        assertEquals(alice.publicKeyHex, decrypted.senderPubkey)
        assertEquals(fixedCreatedAt, decrypted.timestamp)
        assertEquals(NostrProtocol.EnvelopeFormat.NIP44_V2, decrypted.format)
        assertEquals(64, decrypted.rumorId.length)
        assertTrue(decrypted.rumorTags.contains(listOf("p", bob.publicKeyHex)))

        // Retry with same rumorCreatedAt produces a different outer wrap ID but identical rumor ID.
        val retryWrap = NostrProtocol.createNip17PrivateMessage(
            content = body,
            recipientPubkey = bob.publicKeyHex,
            senderIdentity = alice,
            rumorCreatedAt = fixedCreatedAt
        )
        assertNotEquals(giftWrap.id, retryWrap.id)
        val retryDecrypted = NostrProtocol.decryptPrivateMessageDetailed(retryWrap, bob)
        assertNotNull(retryDecrypted)
        assertEquals(decrypted.rumorId, retryDecrypted!!.rumorId)
    }

    @Test
    fun createPrivateMessage_withNip44FormatProducesStandardEnvelope() {
        val alice = NostrIdentity.generate()
        val bob = NostrIdentity.generate()
        val wrap = NostrProtocol.createPrivateMessage(
            content = "bitchat1:payload",
            recipientPubkey = bob.publicKeyHex,
            senderIdentity = alice,
            format = NostrProtocol.EnvelopeFormat.NIP44_V2
        ).single()

        assertTrue(isLikelyNip44v2Payload(wrap.content))
        val detailed = NostrProtocol.decryptPrivateMessageDetailed(wrap, bob)
        assertNotNull(detailed)
        assertEquals("bitchat1:payload", detailed!!.content)
        assertEquals(NostrProtocol.EnvelopeFormat.NIP44_V2, detailed.format)
    }

    @Test
    fun decryptPrivateMessage_rejectsSealWhoseSignerDoesNotMatchRumor() {
        val claimedSender = NostrIdentity.generate()
        val attacker = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val giftWrap = forgedGiftWrap(
            content = "bitchat1:forged",
            claimedSender = claimedSender,
            sealSigner = attacker,
            recipient = recipient
        )

        assertNull(NostrProtocol.decryptPrivateMessage(giftWrap, recipient))
    }

    @Test
    fun decryptPrivateMessage_rejectsStrictNip59Violations() {
        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val bystander = NostrIdentity.generate()

        // 1. Oversized outer ciphertext (> 87,472 bytes)
        val oversized = NostrEvent(
            pubkey = sender.publicKeyHex,
            createdAt = (System.currentTimeMillis() / 1000).toInt(),
            kind = NostrKind.GIFT_WRAP,
            tags = listOf(listOf("p", recipient.publicKeyHex)),
            content = "A".repeat(NostrProtocol.MAXIMUM_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES + 1)
        ).sign(sender.privateKeyHex)
        assertNull(NostrProtocol.decryptPrivateMessageDetailed(oversized, recipient))

        // 2. Wrong p tag or extra recipient p tag
        val validNip17 = NostrProtocol.createNip17PrivateMessage("hello", recipient.publicKeyHex, sender)
        assertNull(NostrProtocol.decryptPrivateMessageDetailed(validNip17, bystander))
        val multiRecipientWrap = validNip17.copy(
            tags = listOf(listOf("p", recipient.publicKeyHex), listOf("p", bystander.publicKeyHex))
        )
        assertFalse(NostrProtocol.isGiftWrapAddressed(multiRecipientWrap, recipient.publicKeyHex))
        assertNull(
            NostrProtocol.decryptPrivateMessageDetailed(
                multiRecipientWrap,
                recipient,
                outerSignatureAlreadyVerified = true
            )
        )

        // 3. Invalid outer signature
        val badOuterSig = validNip17.copy(sig = "0".repeat(128))
        assertNull(NostrProtocol.decryptPrivateMessageDetailed(badOuterSig, recipient))

        // 4. Non-empty seal tags (NIP-59 requires empty seal tags)
        val rumor = unsignedRumor(sender, recipient, "hello")
        val sealWithTags = wrapNip44Seal(
            rumor = rumor,
            sender = sender,
            recipient = recipient,
            sealTags = listOf(listOf("p", recipient.publicKeyHex))
        )
        assertNull(NostrProtocol.decryptPrivateMessageDetailed(sealWithTags, recipient))

        // 5. Invalid seal signature
        val badSealSig = wrapNip44Seal(
            rumor = rumor,
            sender = sender,
            recipient = recipient,
            corruptSealSig = true
        )
        assertNull(NostrProtocol.decryptPrivateMessageDetailed(badSealSig, recipient))

        // 6. Signed rumor (sig != null)
        val signedRumor = rumor.sign(sender.privateKeyHex)
        val wrapWithSignedRumor = wrapNip44Seal(
            rumor = signedRumor,
            sender = sender,
            recipient = recipient
        )
        assertNull(NostrProtocol.decryptPrivateMessageDetailed(wrapWithSignedRumor, recipient))

        // 7. Wrong rumor kind (kind 1 instead of kind 14)
        val wrongKindRumor = rumor.copy(kind = NostrKind.TEXT_NOTE).let {
            it.copy(id = it.computeEventIdHex())
        }
        val wrapWithWrongKind = wrapNip44Seal(
            rumor = wrongKindRumor,
            sender = sender,
            recipient = recipient
        )
        assertNull(NostrProtocol.decryptPrivateMessageDetailed(wrapWithWrongKind, recipient))

        // 8. Mismatched inner/outer envelope format (NIP-44 outer wrapping legacy v2: seal)
        val legacySealContent = NostrCrypto.encryptLegacyBitChatEnvelope(
            plaintext = gson.toJson(rumor),
            recipientPublicKeyHex = recipient.publicKeyHex,
            senderPrivateKeyHex = sender.privateKeyHex
        )
        val legacySeal = NostrEvent(
            pubkey = sender.publicKeyHex,
            createdAt = NostrCrypto.randomizeTimestampUpToPast(),
            kind = NostrKind.SEAL,
            tags = emptyList(),
            content = legacySealContent
        ).sign(sender.privateKeyHex)
        val (wrapPriv, wrapPub) = NostrCrypto.generateKeyPair()
        val convKey = nostrNip44ConversationKey(wrapPriv.hexToByteArray(), recipient.publicKeyHex.hexToByteArray())
        val mixedWrap = NostrEvent(
            pubkey = wrapPub,
            createdAt = NostrCrypto.randomizeTimestampUpToPast(),
            kind = NostrKind.GIFT_WRAP,
            tags = listOf(listOf("p", recipient.publicKeyHex)),
            content = nostrNip44Encrypt(gson.toJson(legacySeal), convKey)
        ).sign(wrapPriv)
        assertNull(NostrProtocol.decryptPrivateMessageDetailed(mixedWrap, recipient))

        // 9. Spoofed rumor ID mismatch
        val spoofedIdRumor = rumor.copy(id = "f".repeat(64))
        val wrapWithSpoofedId = wrapNip44Seal(
            rumor = spoofedIdRumor,
            sender = sender,
            recipient = recipient
        )
        assertNull(NostrProtocol.decryptPrivateMessageDetailed(wrapWithSpoofedId, recipient))
    }

    @Test
    fun dmRelayListKind10050_roundTripAndSsrfFiltering() {
        val alice = NostrIdentity.generate()
        val inputRelays = listOf(
            "WSS://Relay.Example.COM:443/",
            "wss://relay.example.com", // duplicate after normalization
            "wss://relay-two.example.org/nostr/",
            "wss://relay-three.example.net:8443/ws",
            "ws://insecure.example.com",
            "https://wrong-scheme.example.com",
            "wss://user:pass@creds.example.com",
            "wss://relay.example.com?token=secret",
            "wss://relay.example.com#frag",
            "wss://localhost:8080",
            "wss://relay.local",
            "wss://service.internal",
            "wss://hidden.onion",
            "wss://127.0.0.1",
            "wss://10.0.0.1",
            "wss://169.254.169.254",
            "wss://192.168.1.1",
            "wss://[::1]"
        )

        val event = NostrProtocol.createDmRelayListEvent(inputRelays, alice)
        assertEquals(NostrKind.DM_RELAY_LIST, event.kind)
        assertTrue(event.isValidSignature())

        val parsed = NostrProtocol.parseDmRelayList(event)
        assertEquals(
            listOf(
                "wss://relay.example.com",
                "wss://relay-two.example.org/nostr/",
                "wss://relay-three.example.net:8443/ws"
            ),
            parsed
        )

        // Cap at 8 relays
        val tenRelays = (1..10).map { "wss://relay-$it.example.org" }
        val cappedEvent = NostrProtocol.createDmRelayListEvent(tenRelays, alice)
        assertEquals(8, NostrProtocol.parseDmRelayList(cappedEvent).size)

        // Reject invalid signature
        val forged = event.copy(sig = "0".repeat(128))
        assertEquals(emptyList<String>(), NostrProtocol.parseDmRelayList(forged))

        // Reject wrong kind
        val wrongKind = NostrEvent(
            pubkey = alice.publicKeyHex,
            createdAt = (System.currentTimeMillis() / 1000).toInt(),
            kind = NostrKind.TEXT_NOTE,
            tags = listOf(listOf("relay", "wss://relay.example.com")),
            content = ""
        ).sign(alice.privateKeyHex)
        assertEquals(emptyList<String>(), NostrProtocol.parseDmRelayList(wrongKind))
    }

    @Test
    fun geohashPresenceAndEphemeralEvents_signAndVerifyViaCore() = runBlocking {
        val alice = NostrIdentity.generate()
        val presence = NostrProtocol.createGeohashPresenceEvent("u4pru", alice)
        assertEquals(NostrKind.GEOHASH_PRESENCE, presence.kind)
        assertEquals("", presence.content)
        assertEquals(listOf(listOf("g", "u4pru")), presence.tags)
        assertEquals(alice.publicKeyHex, presence.pubkey)
        assertTrue(presence.isValidSignature())

        val chat = NostrProtocol.createEphemeralGeohashEvent(
            content = "hello world",
            geohash = "u4pru",
            senderIdentity = alice,
            nickname = "Alice",
            teleported = true
        )
        assertEquals(NostrKind.EPHEMERAL_EVENT, chat.kind)
        assertEquals("hello world", chat.content)
        assertEquals(
            listOf(listOf("g", "u4pru"), listOf("n", "Alice"), listOf("t", "teleport")),
            chat.tags
        )
        assertTrue(chat.isValidSignature())
    }

    @Test
    fun createPrivateMessage_reservesSlackInsideIosLookback() {
        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()

        assertEquals(
            IOS_DM_LOOKBACK_SECONDS - TIMESTAMP_SAFETY_SLACK_SECONDS,
            NostrCrypto.NIP17_DEFAULT_MAX_PAST_SECONDS
        )

        repeat(20) {
            val beforeCreation = (System.currentTimeMillis() / 1000).toInt()
            val giftWrap = NostrProtocol.createPrivateMessage(
                content = "bitchat1:test",
                recipientPubkey = recipient.publicKeyHex,
                senderIdentity = sender
            ).single()
            val afterCreation = (System.currentTimeMillis() / 1000).toInt()
            val sealJson = NostrCrypto.decryptLegacyBitChatEnvelope(
                ciphertext = giftWrap.content,
                senderPublicKeyHex = giftWrap.pubkey,
                recipientPrivateKeyHex = recipient.privateKeyHex
            )
            val seal = gson.fromJson(sealJson, NostrEvent::class.java)

            assertTimestampWithinIosLookback("gift wrap", giftWrap.createdAt, beforeCreation, afterCreation)
            assertTimestampWithinIosLookback("seal", seal.createdAt, beforeCreation, afterCreation)
        }
    }

    @Test
    fun geoDmConversationKeyAndFallbackIdAndSelfCopyWireHint_delegateToCore() {
        val alice = NostrIdentity.generate()
        val bob = NostrIdentity.generate()

        // GeoDM key is domain-separated by geohash and never collides across geohashes or with account DMs.
        val keyA = NostrProtocol.geoDmConversationKey(bob.publicKeyHex, "u4pru")
        val keyB = NostrProtocol.geoDmConversationKey(bob.publicKeyHex, "9q8yy")
        assertTrue(keyA.startsWith("nostr_"))
        assertEquals(22, keyA.length)
        assertEquals(keyA, NostrProtocol.geoDmConversationKey(bob.publicKeyHex.uppercase(), " U4PRU "))
        assertNotEquals(keyA, keyB)
        assertNotEquals("nostr_${bob.publicKeyHex.take(16)}", keyA)

        // Fallback ID is deterministic 64-char hex.
        val fallback = NostrProtocol.nip17FallbackMessageId(alice.publicKeyHex, 1_700_000_000, "hello")
        assertEquals(64, fallback.length)
        assertEquals(fallback, NostrProtocol.nip17FallbackMessageId(alice.publicKeyHex.uppercase(), 1_700_000_000, "hello"))

        // Single-rumor paired self-copy shares canonical rumorId.
        val pair = NostrProtocol.createNip17PrivateMessageWithSelfCopy(
            content = "paired message",
            recipientPubkey = bob.publicKeyHex,
            senderIdentity = alice,
            rumorCreatedAt = 1_700_000_555
        )
        val decryptedRecipient = requireNotNull(NostrProtocol.decryptPrivateMessageDetailed(pair.toRecipient, bob))
        val decryptedSelf = requireNotNull(NostrProtocol.decryptPrivateMessageDetailed(pair.selfCopy, alice))
        assertEquals(pair.rumorId, decryptedRecipient.rumorId)
        assertEquals(pair.rumorId, decryptedSelf.rumorId)

        // iOS linked-device self-copy tags (`bitchat-mid` & `bitchat-wire`) are surfaced cleanly.
        val iosSelfCopy = NostrProtocol.createNip17PrivateMessage(
            content = "hello from ios",
            recipientPubkey = bob.publicKeyHex,
            senderIdentity = alice,
            extraRumorTags = listOf(
                listOf("bitchat-mid", "orig-msg-42"),
                listOf("bitchat-wire", "bitchatNIP44v2")
            ),
            wrapRecipientPubkey = alice.publicKeyHex,
            rumorCreatedAt = 1_700_000_666
        )
        val decodedSelf = requireNotNull(NostrProtocol.decryptPrivateMessageDetailed(iosSelfCopy, alice))
        assertEquals("orig-msg-42", decodedSelf.originalMessageId)
        assertEquals("bitchatNIP44v2", decodedSelf.wireModeHint)
    }

    private fun unsignedRumor(
        sender: NostrIdentity,
        recipient: NostrIdentity,
        content: String
    ): NostrEvent {
        val base = NostrEvent(
            pubkey = sender.publicKeyHex,
            createdAt = (System.currentTimeMillis() / 1000).toInt(),
            kind = NostrKind.DIRECT_MESSAGE,
            tags = listOf(listOf("p", recipient.publicKeyHex)),
            content = content,
            sig = null
        )
        return base.copy(id = base.computeEventIdHex())
    }

    private fun wrapNip44Seal(
        rumor: NostrEvent,
        sender: NostrIdentity,
        recipient: NostrIdentity,
        sealTags: List<List<String>> = emptyList(),
        corruptSealSig: Boolean = false
    ): NostrEvent {
        val sealConv = nostrNip44ConversationKey(
            sender.privateKeyHex.hexToByteArray(),
            recipient.publicKeyHex.hexToByteArray()
        )
        var seal = NostrEvent(
            pubkey = sender.publicKeyHex,
            createdAt = NostrCrypto.randomizeTimestampUpToPast(),
            kind = NostrKind.SEAL,
            tags = sealTags,
            content = nostrNip44Encrypt(gson.toJson(rumor), sealConv)
        ).sign(sender.privateKeyHex)
        if (corruptSealSig) {
            seal = seal.copy(sig = "0".repeat(128))
        }
        val (wrapPriv, wrapPub) = NostrCrypto.generateKeyPair()
        val wrapConv = nostrNip44ConversationKey(
            wrapPriv.hexToByteArray(),
            recipient.publicKeyHex.hexToByteArray()
        )
        return NostrEvent(
            pubkey = wrapPub,
            createdAt = NostrCrypto.randomizeTimestampUpToPast(),
            kind = NostrKind.GIFT_WRAP,
            tags = listOf(listOf("p", recipient.publicKeyHex)),
            content = nostrNip44Encrypt(gson.toJson(seal), wrapConv)
        ).sign(wrapPriv)
    }

    private fun isLikelyNip44v2Payload(ciphertext: String): Boolean =
        !ciphertext.startsWith("v2:") &&
            !ciphertext.startsWith("#") &&
            ciphertext.length in 132..87_472 &&
            ciphertext[0] == 'A' &&
            ciphertext[1] in 'g'..'v'

    private fun assertTimestampWithinIosLookback(
        envelope: String,
        createdAt: Int,
        beforeCreation: Int,
        afterCreation: Int
    ) {
        assertTrue(
            "$envelope timestamp must leave 2 hours inside the iOS lookback",
            createdAt >= beforeCreation - MAX_OUTBOUND_BACKDATE_SECONDS
        )
        assertTrue(
            "$envelope timestamp must not be in the future",
            createdAt <= afterCreation
        )
    }

    private fun forgedGiftWrap(
        content: String,
        claimedSender: NostrIdentity,
        sealSigner: NostrIdentity,
        recipient: NostrIdentity
    ): NostrEvent {
        val rumorBase = NostrEvent(
            pubkey = claimedSender.publicKeyHex,
            createdAt = (System.currentTimeMillis() / 1000).toInt(),
            kind = NostrKind.DIRECT_MESSAGE,
            tags = listOf(listOf("p", recipient.publicKeyHex)),
            content = content
        )
        val rumor = rumorBase.copy(id = rumorBase.computeEventIdHex())
        val sealContent = NostrCrypto.encryptLegacyBitChatEnvelope(
            plaintext = gson.toJson(rumor),
            recipientPublicKeyHex = recipient.publicKeyHex,
            senderPrivateKeyHex = sealSigner.privateKeyHex
        )
        val seal = NostrEvent(
            pubkey = sealSigner.publicKeyHex,
            createdAt = NostrCrypto.randomizeTimestampUpToPast(),
            kind = NostrKind.SEAL,
            tags = emptyList(),
            content = sealContent
        ).sign(sealSigner.privateKeyHex)

        val (wrapPrivateKey, wrapPublicKey) = NostrCrypto.generateKeyPair()
        val giftWrapContent = NostrCrypto.encryptLegacyBitChatEnvelope(
            plaintext = gson.toJson(seal),
            recipientPublicKeyHex = recipient.publicKeyHex,
            senderPrivateKeyHex = wrapPrivateKey
        )
        return NostrEvent(
            pubkey = wrapPublicKey,
            createdAt = NostrCrypto.randomizeTimestampUpToPast(),
            kind = NostrKind.GIFT_WRAP,
            tags = listOf(listOf("p", recipient.publicKeyHex)),
            content = giftWrapContent
        ).sign(wrapPrivateKey)
    }

    private companion object {
        const val IOS_DM_LOOKBACK_SECONDS = 86_400
        const val TIMESTAMP_SAFETY_SLACK_SECONDS = 7_200
        const val MAX_OUTBOUND_BACKDATE_SECONDS =
            IOS_DM_LOOKBACK_SECONDS - TIMESTAMP_SAFETY_SLACK_SECONDS
    }
}
