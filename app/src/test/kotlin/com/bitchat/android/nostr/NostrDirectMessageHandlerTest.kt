package com.bitchat.android.nostr

import com.bitchat.android.ui.EnglishStrings
import android.os.Build
import com.bitchat.android.features.media.remote.RemoteMediaFixture
import com.bitchat.android.model.BitchatMessageType
import com.bitchat.android.model.NoisePayloadType
import com.bitchat.android.model.remoteMedia
import com.bitchat.android.services.AppStateStore
import com.bitchat.android.services.ConversationRepository
import com.bitchat.android.services.ConversationStorageCipher
import com.bitchat.android.services.InMemoryConversationStorageCipher
import com.bitchat.android.services.SeenMessageStore
import com.bitchat.android.ui.ChatState
import com.bitchat.android.services.DataManager
import com.bitchat.android.ui.MessageManager
import com.bitchat.android.ui.NoiseSessionDelegate
import com.bitchat.android.service.notifications.NotificationTextUtils
import com.bitchat.android.ui.PrivateChatManager
import com.google.gson.Gson
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.P], manifest = Config.NONE)
@OptIn(ExperimentalCoroutinesApi::class)
class NostrDirectMessageHandlerTest {
    private val gson = Gson()
    private lateinit var scope: CoroutineScope
    private lateinit var conversationRepository: ConversationRepository
    private lateinit var conversationDatabaseName: String

    @Before
    fun setUp() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        AppStateStore.clear()
        conversationDatabaseName = "nostr-dm-${UUID.randomUUID()}.db"
        conversationRepository = ConversationRepository(
            context = RuntimeEnvironment.getApplication(),
            dispatcher = Dispatchers.Unconfined,
            databaseName = conversationDatabaseName,
            storageCipher = InMemoryConversationStorageCipher()
        )
        AppStateStore.setConversationRepositoryForTest(conversationRepository)
    }

    @After
    fun tearDown() {
        AppStateStore.clear()
        AppStateStore.setConversationRepositoryForTest(null)
        conversationRepository.closeForTest()
        RuntimeEnvironment.getApplication()
            .deleteDatabase(conversationDatabaseName)
        scope.cancel()
        Dispatchers.resetMain()
    }

    @Test
    fun `thirty-hour offline messages retain authenticated rumor time instead of gift wrap time`() {
        val application = RuntimeEnvironment.getApplication()
        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(application)
        val messageManager = MessageManager(state)
        val privateChatManager = PrivateChatManager(
            state = state,
            messageManager = messageManager,
            dataManager = dataManager,
            noiseSessionDelegate = mock<NoiseSessionDelegate>(),
            strings = EnglishStrings
        )
        val seenStore = mock<SeenMessageStore>()
        whenever(seenStore.hasDelivered(any())).thenReturn(true)
        whenever(seenStore.hasBeenReadLocally(any())).thenReturn(false)
        val handler = NostrDirectMessageHandler(
            application = application,
            state = state,
            privateChatManager = privateChatManager,
            updateDeliveryStatus = { _, _, _ -> },
            scope = scope,
            repo = GeohashRepository(application, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { seenStore },
            nostrTransportProvider = { mock<NostrTransport>() }
        )
        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val now = (System.currentTimeMillis() / 1000).toInt()
        val firstRumorTime = now - 30 * 60 * 60
        val secondRumorTime = now - 60
        val firstId = "first-real-time"
        val secondId = "second-real-time"

        val first = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = "first",
                    messageID = firstId
                )
            ),
            sender = sender,
            recipient = recipient,
            rumorCreatedAt = firstRumorTime,
            giftWrapCreatedAt = firstRumorTime - 22 * 60 * 60
        )
        val second = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = "second",
                    messageID = secondId
                )
            ),
            sender = sender,
            recipient = recipient,
            rumorCreatedAt = secondRumorTime,
            giftWrapCreatedAt = now - 86_400
        )

        handler.onGiftWrap(first, "", recipient)
        waitForMessage(state, firstId)
        handler.onGiftWrap(second, "", recipient)
        waitForMessage(state, secondId)

        val messages = state.getPrivateChatsValue().values.single()
        assertEquals(listOf(firstId, secondId), messages.map { it.id })
        assertEquals(firstRumorTime * 1000L, messages[0].timestamp.time)
        assertEquals(secondRumorTime * 1000L, messages[1].timestamp.time)
    }

    @Test
    fun `message received while our clock is wrong arrives once it is corrected`() {
        val application = RuntimeEnvironment.getApplication()
        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(application)
        val realNow = System.currentTimeMillis() / 1000
        var clock = realNow - 30L * 86_400L
        val forgotten = mutableListOf<String>()
        val handler = NostrDirectMessageHandler(
            application = application,
            state = state,
            privateChatManager = PrivateChatManager(
                state = state,
                messageManager = MessageManager(state),
                dataManager = dataManager,
                noiseSessionDelegate = mock<NoiseSessionDelegate>(),
                strings = EnglishStrings
            ),
            updateDeliveryStatus = { _, _, _ -> },
            scope = scope,
            repo = GeohashRepository(application, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { mock<SeenMessageStore>() },
            nostrTransportProvider = { mock<NostrTransport>() },
            clockSeconds = { clock },
            forgetRelayEvent = { forgotten += it }
        )
        val recipient = NostrIdentity.generate()
        val giftWrap = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(content = "hello", messageID = "clock")
            ),
            sender = NostrIdentity.generate(),
            recipient = recipient,
            rumorCreatedAt = realNow.toInt() - 60,
            giftWrapCreatedAt = realNow.toInt() - 60
        )

        handler.onGiftWrap(giftWrap, "", recipient)
        assertEquals(listOf(giftWrap.id), forgotten)
        assertEquals(0, state.getPrivateChatsValue().values.sumOf { it.size })

        clock = realNow
        handler.onGiftWrap(giftWrap, "", recipient)
        waitForMessage(state, "clock")
        assertEquals(1, forgotten.size)
    }

    @Test
    fun `blocked geohash sender gets no delivery ack`() {
        val application = RuntimeEnvironment.getApplication()
        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(application)
        val privateChatManager = PrivateChatManager(
            state = state,
            messageManager = MessageManager(state),
            dataManager = dataManager,
            noiseSessionDelegate = mock<NoiseSessionDelegate>(),
            strings = EnglishStrings
        )
        val seenStore = mock<SeenMessageStore>()
        val handler = NostrDirectMessageHandler(
            application = application,
            state = state,
            privateChatManager = privateChatManager,
            updateDeliveryStatus = { _, _, _ -> },
            scope = scope,
            repo = GeohashRepository(application, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { seenStore },
            nostrTransportProvider = { mock<NostrTransport>() }
        )
        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        dataManager.addGeohashBlockedUser(sender.publicKeyHex.lowercase())
        val now = (System.currentTimeMillis() / 1000).toInt()

        val giftWrap = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = "hello",
                    messageID = "blocked-message"
                )
            ),
            sender = sender,
            recipient = recipient,
            rumorCreatedAt = now - 60,
            giftWrapCreatedAt = now - 5
        )

        try {
            handler.onGiftWrap(giftWrap, "zzzzzz", recipient)

            // The handler runs on an unconfined scope and drops a blocked sender before
            // its first suspension, so nothing can still be in flight here.
            assertEquals(emptyList<String>(), state.getPrivateChatsValue().values.flatten().map { it.id })
            verify(seenStore, never()).hasDelivered(any())
            verify(seenStore, never()).markDelivered(any())
        } finally {
            dataManager.removeGeohashBlockedUser(sender.publicKeyHex.lowercase())
        }
    }

    @Test
    fun `group traffic reaches groups only through the account identity`() {
        val application = RuntimeEnvironment.getApplication()
        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(application)
        val messages = mutableListOf<List<Byte>>()
        val states = mutableListOf<Triple<NoisePayloadType, List<Byte>, String>>()
        val handler = NostrDirectMessageHandler(
            application = application,
            state = state,
            privateChatManager = PrivateChatManager(
                state = state,
                messageManager = MessageManager(state),
                dataManager = dataManager,
                noiseSessionDelegate = mock<NoiseSessionDelegate>(),
                strings = EnglishStrings
            ),
            updateDeliveryStatus = { _, _, _ -> },
            scope = scope,
            repo = GeohashRepository(application, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { mock<SeenMessageStore>() },
            onGroupMessage = { messages += it.toList() },
            onGroupState = { type, payload, sender ->
                states += Triple(type, payload.toList(), sender)
            }
        )
        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val now = (System.currentTimeMillis() / 1000).toInt()
        val peerID = "0011223344556677"
        fun receive(content: String?, geohash: String) = handler.onGiftWrap(
            privateMessageGiftWrap(requireNotNull(content), sender, recipient, now - 60, now - 5),
            geohash,
            recipient
        )
        fun message(value: Byte) = NostrEmbeddedBitChat.encodeGroupMessageForNostr(
            byteArrayOf(value), recipient.publicKeyHex, peerID
        )
        fun invite(value: Byte) = NostrEmbeddedBitChat.encodeGroupStateForNostr(
            NoisePayloadType.GROUP_INVITE, byteArrayOf(value), recipient.publicKeyHex, peerID
        )

        receive(message(1), geohash = "zzzzzz")
        receive(invite(2), geohash = "zzzzzz")
        receive(message(3), geohash = "")
        receive(invite(4), geohash = "")

        assertEquals(listOf(listOf<Byte>(3)), messages)
        assertEquals(
            listOf(
                Triple(NoisePayloadType.GROUP_INVITE, listOf<Byte>(4), sender.publicKeyHex)
            ),
            states
        )
        assertEquals(emptyMap<String, Any>(), state.getPrivateChatsValue())
    }

    @Test
    fun `media reference arrives as a photo that is not loaded yet`() {
        val application = RuntimeEnvironment.getApplication()
        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(application)
        val seenStore = mock<SeenMessageStore>()
        whenever(seenStore.hasDelivered(any())).thenReturn(true)
        whenever(seenStore.hasBeenReadLocally(any())).thenReturn(false)
        val handler = NostrDirectMessageHandler(
            application = application,
            state = state,
            privateChatManager = PrivateChatManager(
                state = state,
                messageManager = MessageManager(state),
                dataManager = dataManager,
                noiseSessionDelegate = mock<NoiseSessionDelegate>(),
                strings = EnglishStrings
            ),
            updateDeliveryStatus = { _, _, _ -> },
            scope = scope,
            repo = GeohashRepository(application, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { seenStore },
            nostrTransportProvider = { mock<NostrTransport>() }
        )
        val recipient = NostrIdentity.generate()
        val now = (System.currentTimeMillis() / 1000).toInt()

        handler.onGiftWrap(
            privateMessageGiftWrap(
                content = requireNotNull(
                    NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                        content = RemoteMediaFixture.MARKER,
                        messageID = "photo"
                    )
                ),
                sender = NostrIdentity.generate(),
                recipient = recipient,
                rumorCreatedAt = now - 60,
                giftWrapCreatedAt = now - 5
            ),
            "",
            recipient
        )
        waitForMessage(state, "photo")

        val message = state.getPrivateChatsValue().values.single().single()
        assertEquals(BitchatMessageType.Image, message.type)
        assertEquals(RemoteMediaFixture.URL, message.remoteMedia?.url)
        // Reactions find it by this ID once the content has become a local path.
        assertEquals("photo", message.wireMessageID)
        assertEquals("Sent an image", NotificationTextUtils.buildPrivateMessagePreview(message))
    }

    @Test
    fun `account DM from a known contact shows the contact nickname`() {
        val state = ChatState(scope).apply { setNickname("recipient") }
        val lookedUp = mutableListOf<String>()
        val handler = handlerWithContactNames(state) { conversationID ->
            lookedUp += conversationID
            "Cedar"
        }
        val recipient = NostrIdentity.generate()

        handler.onGiftWrap(textGiftWrap("contact-dm", recipient), "", recipient)
        waitForMessage(state, "contact-dm")

        val message = state.getPrivateChatsValue().values.flatten().single { it.id == "contact-dm" }
        assertEquals("Cedar", message.sender)
        assertEquals(listOf(message.senderPeerID), lookedUp)
    }

    @Test
    fun `geohash DM keeps the geohash name even when a contact name exists`() {
        val state = ChatState(scope).apply { setNickname("recipient") }
        val handler = handlerWithContactNames(state) { "Cedar" }
        val recipient = NostrIdentity.generate()

        handler.onGiftWrap(textGiftWrap("geo-dm", recipient), "zzzzzz", recipient)
        waitForMessage(state, "geo-dm")

        val message = state.getPrivateChatsValue().values.flatten().single { it.id == "geo-dm" }
        assertEquals("anon", message.sender.substringBefore("#"))
    }

    @Test
    fun `duplicate Nostr DM retry re-sends delivery ack without duplicating conversation message`() {
        val application = RuntimeEnvironment.getApplication()
        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(application)
        val seenStore = mock<SeenMessageStore>()
        var deliveredInStore = false
        whenever(seenStore.hasDelivered(any())).thenAnswer { deliveredInStore }
        whenever(seenStore.markDelivered(any())).thenAnswer {
            deliveredInStore = true
            Unit
        }
        whenever(seenStore.hasBeenReadLocally(any())).thenReturn(false)

        val ackedMessageIds = mutableListOf<String>()
        val nostrTransport = mock<NostrTransport>()
        whenever(nostrTransport.sendDeliveryAckAccount(any(), any(), any())).thenAnswer { invocation ->
            ackedMessageIds += invocation.getArgument<String>(0)
            Unit
        }
        whenever(nostrTransport.sendDeliveryAckGeohash(any(), any(), any())).thenAnswer { invocation ->
            ackedMessageIds += invocation.getArgument<String>(0)
            Unit
        }
        val handler = NostrDirectMessageHandler(
            application = application,
            state = state,
            privateChatManager = PrivateChatManager(
                state = state,
                messageManager = MessageManager(state),
                dataManager = dataManager,
                noiseSessionDelegate = mock<NoiseSessionDelegate>(),
                strings = EnglishStrings
            ),
            updateDeliveryStatus = { _, _, _ -> },
            scope = scope,
            repo = GeohashRepository(application, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { seenStore },
            nostrTransportProvider = { nostrTransport }
        )

        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val now = (System.currentTimeMillis() / 1000).toInt()
        val messageId = "retry-dm-id"
        val embedded = requireNotNull(
            NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                content = "hello again",
                messageID = messageId
            )
        )

        // Initial delivery arrives and sends ACK #1.
        handler.onGiftWrap(
            privateMessageGiftWrap(embedded, sender, recipient, now - 60, now - 5),
            "",
            recipient
        )
        waitForMessage(state, messageId)
        assertEquals(listOf(messageId), ackedMessageIds)
        assertEquals(1, state.getPrivateChatsValue().values.flatten().count { it.id == messageId })

        // Outbox retry (fresh giftWrap ID, same messageID) while message is still in memory:
        // stays idempotent in UI state and re-sends ACK #2.
        handler.onGiftWrap(
            privateMessageGiftWrap(embedded, sender, recipient, now - 50, now - 3),
            "",
            recipient
        )
        assertEquals(listOf(messageId, messageId), ackedMessageIds)
        assertEquals(1, state.getPrivateChatsValue().values.flatten().count { it.id == messageId })

        // Outbox retry after in-memory history is unloaded while seenStore.hasDelivered is true:
        // still re-sends ACK #3 so the sender's outbox can settle.
        state.setPrivateChats(emptyMap())
        handler.onGiftWrap(
            privateMessageGiftWrap(embedded, sender, recipient, now - 40, now - 1),
            "",
            recipient
        )
        assertEquals(listOf(messageId, messageId, messageId), ackedMessageIds)
    }

    @Test
    fun `implausible gift-wrap and rumor timestamps are rejected for both account and geohash DMs`() {
        val application = RuntimeEnvironment.getApplication()
        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(application)
        val seenStore = mock<SeenMessageStore>()
        whenever(seenStore.hasDelivered(any())).thenReturn(true)
        whenever(seenStore.hasBeenReadLocally(any())).thenReturn(false)
        val nowSec = 1_750_000_000L
        val handler = NostrDirectMessageHandler(
            application = application,
            state = state,
            privateChatManager = PrivateChatManager(
                state = state,
                messageManager = MessageManager(state),
                dataManager = dataManager,
                noiseSessionDelegate = mock<NoiseSessionDelegate>(),
                strings = EnglishStrings
            ),
            updateDeliveryStatus = { _, _, _ -> },
            scope = scope,
            repo = GeohashRepository(application, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { seenStore },
            nostrTransportProvider = { mock<NostrTransport>() },
            clockSeconds = { nowSec }
        )
        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()

        fun wrap(id: String, rumorTs: Int, wrapTs: Int): NostrEvent = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = "body-$id",
                    messageID = id
                )
            ),
            sender = sender,
            recipient = recipient,
            rumorCreatedAt = rumorTs,
            giftWrapCreatedAt = wrapTs
        )

        val now = nowSec.toInt()
        for (geohash in listOf("", "zzzzzz")) {
            val tag = if (geohash.isEmpty()) "acct" else "geo"
            handler.onGiftWrap(wrap("$tag-old-wrap", now - 60, now - 346_501), geohash, recipient)
            handler.onGiftWrap(wrap("$tag-future-wrap", now - 60, now + 1_801), geohash, recipient)
            handler.onGiftWrap(wrap("$tag-old-rumor", now - 173_701, now - 60), geohash, recipient)
            handler.onGiftWrap(wrap("$tag-future-rumor", now + 901, now - 60), geohash, recipient)
        }

        assertEquals(
            emptyList<String>(),
            state.getPrivateChatsValue().values.flatten().map { it.id }
        )

        // Boundary-valid geohash DM is accepted
        handler.onGiftWrap(wrap("geo-valid", now - 173_700, now - 346_500), "zzzzzz", recipient)
        waitForMessage(state, "geo-valid")
        assertEquals(
            listOf("geo-valid"),
            state.getPrivateChatsValue().values.flatten().map { it.id }
        )
    }

    @Test
    fun `decryptPrivateMessageDetailed rejects fractional or string rumor created_at`() {
        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val now = 1_750_000_000

        fun wrapWithRawRumorJson(rumorJson: String): NostrEvent {
            val sealContent = NostrCrypto.encryptLegacyBitChatEnvelope(
                plaintext = rumorJson,
                recipientPublicKeyHex = recipient.publicKeyHex,
                senderPrivateKeyHex = sender.privateKeyHex
            )
            val seal = NostrEvent(
                pubkey = sender.publicKeyHex,
                createdAt = now - 10,
                kind = NostrKind.SEAL,
                tags = emptyList(),
                content = sealContent
            ).sign(sender.privateKeyHex)
            val (wrapPriv, wrapPub) = NostrCrypto.generateKeyPair()
            val wrapContent = NostrCrypto.encryptLegacyBitChatEnvelope(
                plaintext = gson.toJson(seal),
                recipientPublicKeyHex = recipient.publicKeyHex,
                senderPrivateKeyHex = wrapPriv
            )
            return NostrEvent(
                pubkey = wrapPub,
                createdAt = now - 5,
                kind = NostrKind.GIFT_WRAP,
                tags = listOf(listOf("p", recipient.publicKeyHex)),
                content = wrapContent
            ).sign(wrapPriv)
        }

        val fractionalRumor =
            """{"id":"","pubkey":"${sender.publicKeyHex}","created_at":1750000000.5,"kind":14,"tags":[["p","${recipient.publicKeyHex}"]],"content":"hi"}"""
        val stringRumor =
            """{"id":"","pubkey":"${sender.publicKeyHex}","created_at":"1750000000","kind":14,"tags":[["p","${recipient.publicKeyHex}"]],"content":"hi"}"""

        org.junit.Assert.assertNull(
            NostrProtocol.decryptPrivateMessageDetailed(wrapWithRawRumorJson(fractionalRumor), recipient)
        )
        org.junit.Assert.assertNull(
            NostrProtocol.decryptPrivateMessageDetailed(wrapWithRawRumorJson(stringRumor), recipient)
        )
    }

    @Test
    fun `nostr DM notifications fire for admitted NIP-17 and bitchat1 messages when not viewing`() {
        val state = ChatState(scope).apply { setNickname("recipient") }
        val notified = mutableListOf<Triple<String, String, String>>()
        val handler = handlerWithContactNames(
            state = state,
            onNotifyPrivateMessage = { conversationID, senderNickname, message ->
                notified += Triple(conversationID, senderNickname, NotificationTextUtils.buildPrivateMessagePreview(message))
            }
        ) { "Cedar" }
        val recipient = NostrIdentity.generate()
        val now = (System.currentTimeMillis() / 1000).toInt()

        handler.onGiftWrap(textGiftWrap("nostr-dm-1", recipient), "", recipient)
        waitForMessage(state, "nostr-dm-1")

        handler.onGiftWrap(
            NostrProtocol.createPrivateMessage(
                content = "plain nip17 hello",
                recipientPubkey = recipient.publicKeyHex,
                senderIdentity = NostrIdentity.generate(),
                format = NostrProtocol.EnvelopeFormat.NIP44_V2,
                rumorCreatedAt = now - 30
            ).single(),
            "",
            recipient
        )
        kotlinx.coroutines.runBlocking {
            withTimeout(5_000) {
                while (notified.size < 2) delay(10)
            }
        }

        assertEquals(2, notified.size)
        assertEquals("Cedar", notified[0].second)
        assertEquals("hello", notified[0].third)
        assertEquals("plain nip17 hello", notified[1].third)
    }

    @Test
    fun `backgrounded bitchat1 nostr DM notifies even when that conversation remained selected`() {
        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val convKey = "nostr_${sender.publicKeyHex.take(16)}"
        val state = ChatState(scope).apply {
            setNickname("recipient")
            setSelectedPrivateChatPeer(convKey)
        }
        val notified = mutableListOf<String>()
        val handler = handlerWithContactNames(
            state = state,
            isAppInBackground = { true },
            onNotifyPrivateMessage = { _, _, message ->
                notified += message.id
            }
        ) { "Cedar" }
        val now = (System.currentTimeMillis() / 1000).toInt()
        val giftWrap = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = "hello while backgrounded",
                    messageID = "nostr-bg-1"
                )
            ),
            sender = sender,
            recipient = recipient,
            rumorCreatedAt = now - 30,
            giftWrapCreatedAt = now - 5
        )

        handler.onGiftWrap(giftWrap, "", recipient)
        waitForMessage(state, "nostr-bg-1")
        kotlinx.coroutines.runBlocking {
            withTimeout(5_000) {
                while (notified.isEmpty()) delay(10)
            }
        }

        assertEquals(listOf("nostr-bg-1"), notified)
        assertEquals(
            mapOf(convKey to 1),
            AppStateStore.unreadPrivateMessageIDs.value.mapValues { it.value.size }
        )
    }

    @Test
    fun `a nostr DM whose chat is left during its write is unread and notifies`() {
        val memoryCipher = InMemoryConversationStorageCipher()
        val leavingRepository = ConversationRepository(
            context = RuntimeEnvironment.getApplication(),
            dispatcher = Dispatchers.Unconfined,
            databaseName = conversationDatabaseName,
            storageCipher = object : ConversationStorageCipher by memoryCipher {
                override fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray {
                    AppStateStore.hidePrivateChat()
                    return memoryCipher.encrypt(plaintext, associatedData)
                }
            }
        )
        AppStateStore.setConversationRepositoryForTest(leavingRepository)
        try {
            val sender = NostrIdentity.generate()
            val recipient = NostrIdentity.generate()
            val convKey = "nostr_${sender.publicKeyHex.take(16)}"
            val notified = mutableListOf<String>()
            val handler = handlerWithContactNames(
                state = ChatState(scope).apply { setNickname("recipient") },
                onNotifyPrivateMessage = { _, _, message -> notified += message.id }
            ) { "Cedar" }
            val now = (System.currentTimeMillis() / 1000).toInt()
            AppStateStore.showPrivateChat(convKey, owner = this)

            handler.onGiftWrap(
                privateMessageGiftWrap(
                    content = requireNotNull(
                        NostrEmbeddedBitChat.encodePMForNostrNoRecipient("hello", "nostr-left-1")
                    ),
                    sender = sender,
                    recipient = recipient,
                    rumorCreatedAt = now - 30,
                    giftWrapCreatedAt = now - 5
                ),
                "",
                recipient
            )
            kotlinx.coroutines.runBlocking {
                withTimeout(5_000) {
                    while (notified.isEmpty()) delay(10)
                }
            }

            assertEquals(listOf("nostr-left-1"), notified)
            assertEquals(
                mapOf(convKey to setOf("nostr-left-1")),
                AppStateStore.unreadPrivateMessageIDs.value
            )
        } finally {
            AppStateStore.setConversationRepositoryForTest(conversationRepository)
            leavingRepository.closeForTest()
        }
    }

    @Test
    fun `geohash DM uses domain-separated conversation key that never collides with account DM`() {
        val state = ChatState(scope).apply { setNickname("recipient") }
        val handler = handlerWithContactNames(state) { "Cedar" }
        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val now = (System.currentTimeMillis() / 1000).toInt()
        val accountWrap = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient("from account", "acct-iso-1")
            ),
            sender = sender,
            recipient = recipient,
            rumorCreatedAt = now - 30,
            giftWrapCreatedAt = now - 5
        )
        val geoWrap = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient("from geohash", "geo-iso-1")
            ),
            sender = sender,
            recipient = recipient,
            rumorCreatedAt = now - 25,
            giftWrapCreatedAt = now - 4
        )

        handler.onGiftWrap(accountWrap, "", recipient)
        handler.onGiftWrap(geoWrap, "u4pru", recipient)
        waitForMessage(state, "acct-iso-1")
        waitForMessage(state, "geo-iso-1")

        val expectedAccountKey = "nostr_${sender.publicKeyHex.take(16)}"
        val expectedGeoKey = NostrProtocol.geoDmConversationKey(sender.publicKeyHex, "u4pru")
        org.junit.Assert.assertTrue(expectedAccountKey != expectedGeoKey)
        val chats = state.getPrivateChatsValue()
        org.junit.Assert.assertTrue("Account DM must live under account key", chats[expectedAccountKey]?.any { it.id == "acct-iso-1" } == true)
        org.junit.Assert.assertTrue("Geohash DM must live under geohash-scoped key", chats[expectedGeoKey]?.any { it.id == "geo-iso-1" } == true)
        assertEquals("u4pru", GeohashConversationRegistry.get(expectedGeoKey))
        assertEquals(null, GeohashConversationRegistry.get(expectedAccountKey))
    }

    @Test
    fun `forged outer gift wrap signature does not poison dedupe for valid event with same id`() {
        val recipient = NostrIdentity.generate()
        val state = ChatState(scope).apply { setNickname("recipient") }
        val handler = handlerWithContactNames(state = state) { null }
        val genuine = textGiftWrap("dedupe-poison-check", recipient)
        val forged = genuine.copy(sig = "00".repeat(64))

        handler.onGiftWrap(forged, "", recipient)
        assertEquals(emptyList<String>(), state.getPrivateChatsValue().values.flatten().map { it.id })

        handler.onGiftWrap(genuine, "", recipient)
        waitForMessage(state, "dedupe-poison-check")
        assertEquals(
            listOf("dedupe-poison-check"),
            state.getPrivateChatsValue().values.flatten().map { it.id }
        )
    }

    @Test
    fun `geohash dm favorite control is rejected and never mutates favorites`() {
        val app = RuntimeEnvironment.getApplication()
        val favPrefs = app.getSharedPreferences(
            "favorites-geodm-reject-${UUID.randomUUID()}",
            android.content.Context.MODE_PRIVATE
        )
        com.bitchat.android.favorites.FavoritesPersistenceService.initializeForTesting(
            com.bitchat.android.identity.SecureIdentityStateManager(favPrefs, testOnly = true)
        )
        val peer = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val peerNoiseKey = ByteArray(32) { 0x33 }
        com.bitchat.android.favorites.FavoritesPersistenceService.shared.updateFavoriteStatus(
            peerNoiseKey, "Peer", true
        )
        com.bitchat.android.favorites.FavoritesPersistenceService.shared.updateNostrPublicKey(
            peerNoiseKey, peer.npub
        )

        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(app)
        val nostrTransport = mock<NostrTransport>()
        val handler = NostrDirectMessageHandler(
            application = app,
            state = state,
            privateChatManager = PrivateChatManager(
                state = state,
                messageManager = MessageManager(state),
                dataManager = dataManager,
                noiseSessionDelegate = mock<NoiseSessionDelegate>(),
                strings = EnglishStrings
            ),
            updateDeliveryStatus = { _, _, _ -> },
            scope = scope,
            repo = GeohashRepository(app, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { mock<SeenMessageStore>() },
            nostrTransportProvider = { nostrTransport }
        )
        val now = (System.currentTimeMillis() / 1000).toInt()
        val giftWrap = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = "[FAVORITED]:${peer.npub}",
                    messageID = "geodm-fav-control"
                )
            ),
            sender = peer,
            recipient = recipient,
            rumorCreatedAt = now - 30,
            giftWrapCreatedAt = now - 5
        )

        handler.onGiftWrap(giftWrap, "u4pruy", recipient)

        assertEquals(
            false,
            com.bitchat.android.favorites.FavoritesPersistenceService.shared
                .getFavoriteStatus(peerNoiseKey)?.theyFavoritedUs
        )
        verify(nostrTransport, never()).sendDeliveryAckGeohash(any(), any(), any())
        verify(nostrTransport, never()).sendDeliveryAckAccount(any(), any(), any())
    }

    @Test
    fun `spoofed unfavorite control naming another peer npub is rejected over nostr`() {
        val app = RuntimeEnvironment.getApplication()
        val favPrefs = app.getSharedPreferences(
            "favorites-spoof-reject-${UUID.randomUUID()}",
            android.content.Context.MODE_PRIVATE
        )
        com.bitchat.android.favorites.FavoritesPersistenceService.initializeForTesting(
            com.bitchat.android.identity.SecureIdentityStateManager(favPrefs, testOnly = true)
        )
        val victim = NostrIdentity.generate()
        val attacker = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val victimNoiseKey = ByteArray(32) { 0x44 }
        com.bitchat.android.favorites.FavoritesPersistenceService.shared.updateFavoriteStatus(
            victimNoiseKey, "Victim", true
        )
        com.bitchat.android.favorites.FavoritesPersistenceService.shared.updatePeerFavoritedUs(
            victimNoiseKey, true
        )
        com.bitchat.android.favorites.FavoritesPersistenceService.shared.updateNostrPublicKey(
            victimNoiseKey, victim.npub
        )

        val state = ChatState(scope).apply { setNickname("recipient") }
        val handler = handlerWithContactNames(state = state) { null }
        val now = (System.currentTimeMillis() / 1000).toInt()
        val spoofed = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = "[UNFAVORITED]:${victim.npub}",
                    messageID = "spoofed-unfav"
                )
            ),
            sender = attacker,
            recipient = recipient,
            rumorCreatedAt = now - 30,
            giftWrapCreatedAt = now - 5
        )

        handler.onGiftWrap(spoofed, "", recipient)

        assertEquals(
            true,
            com.bitchat.android.favorites.FavoritesPersistenceService.shared
                .getFavoriteStatus(victimNoiseKey)?.theyFavoritedUs
        )
    }

    @Test
    fun `valid account nostr favorite control updates state without sending delivery ack`() {
        val app = RuntimeEnvironment.getApplication()
        val favPrefs = app.getSharedPreferences(
            "favorites-valid-noack-${UUID.randomUUID()}",
            android.content.Context.MODE_PRIVATE
        )
        com.bitchat.android.favorites.FavoritesPersistenceService.initializeForTesting(
            com.bitchat.android.identity.SecureIdentityStateManager(favPrefs, testOnly = true)
        )
        val peer = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val peerNoiseKey = ByteArray(32) { 0x55 }
        com.bitchat.android.favorites.FavoritesPersistenceService.shared.updateFavoriteStatus(
            peerNoiseKey, "Peer", true
        )
        com.bitchat.android.favorites.FavoritesPersistenceService.shared.updateNostrPublicKey(
            peerNoiseKey, peer.npub
        )

        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(app)
        val nostrTransport = mock<NostrTransport>()
        val handler = NostrDirectMessageHandler(
            application = app,
            state = state,
            privateChatManager = PrivateChatManager(
                state = state,
                messageManager = MessageManager(state),
                dataManager = dataManager,
                noiseSessionDelegate = mock<NoiseSessionDelegate>(),
                strings = EnglishStrings
            ),
            updateDeliveryStatus = { _, _, _ -> },
            scope = scope,
            repo = GeohashRepository(app, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { mock<SeenMessageStore>() },
            nostrTransportProvider = { nostrTransport }
        )
        val now = (System.currentTimeMillis() / 1000).toInt()
        val giftWrap = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = "[FAVORITED]:${peer.npub}",
                    messageID = "valid-fav-control"
                )
            ),
            sender = peer,
            recipient = recipient,
            rumorCreatedAt = now - 30,
            giftWrapCreatedAt = now - 5
        )

        handler.onGiftWrap(giftWrap, "", recipient)

        assertEquals(
            true,
            com.bitchat.android.favorites.FavoritesPersistenceService.shared
                .getFavoriteStatus(peerNoiseKey)?.theyFavoritedUs
        )
        verify(nostrTransport, never()).sendDeliveryAckAccount(any(), any(), any())
        verify(nostrTransport, never()).sendDeliveryAckGeohash(any(), any(), any())
    }

    @Test
    fun `signed favorite naming the noise key of a peer we met does not bind the sender npub`() {
        assertEquals(null, npubBoundAfterSignedFavorite(peerIsKnown = true))
    }

    @Test
    fun `signed favorite from a stranger binds the sender npub`() {
        assertNotNull(npubBoundAfterSignedFavorite(peerIsKnown = false))
    }

    /** A signed favorite control for a Noise key whose owner we met on the mesh, or never met. */
    private fun npubBoundAfterSignedFavorite(peerIsKnown: Boolean): String? {
        val app = RuntimeEnvironment.getApplication()
        val identities = com.bitchat.android.identity.SecureIdentityStateManager(
            app.getSharedPreferences("identity-${UUID.randomUUID()}", android.content.Context.MODE_PRIVATE),
            testOnly = true
        )
        val favorites = com.bitchat.android.favorites.FavoritesPersistenceService
        favorites.initializeForTesting(identities)
        val directory = com.bitchat.android.services.ContactDirectory
        val previousProvider = directory.identityManagerProvider
        directory.identityManagerProvider = { identities }
        try {
            val noiseKey = ByteArray(32) { 0x66 }
            if (peerIsKnown) {
                val resolver = com.bitchat.android.services.ContactIdentityResolver
                identities.cachePeerFingerprint(resolver.peerIdForNoiseKey(noiseKey), resolver.fingerprintHex(noiseKey))
            }
            val sender = NostrIdentity.generate()
            val recipient = NostrIdentity.generate()
            val control = requireNotNull(
                com.bitchat.android.favorites.FavoriteControlMessage.encodeSigned(
                    nostrPrivateKeyHex = sender.privateKeyHex,
                    nostrNpub = sender.npub,
                    noisePublicKey = noiseKey,
                    signingPublicKey = ByteArray(32) { 0x67 }
                )
            )
            val now = (System.currentTimeMillis() / 1000).toInt()
            val giftWrap = privateMessageGiftWrap(
                content = requireNotNull(
                    NostrEmbeddedBitChat.encodePMForNostrNoRecipient(content = control, messageID = "signed-fav")
                ),
                sender = sender,
                recipient = recipient,
                rumorCreatedAt = now - 30,
                giftWrapCreatedAt = now - 5
            )
            handlerWithContactNames(state = ChatState(scope).apply { setNickname("recipient") }) { null }
                .onGiftWrap(giftWrap, "", recipient)
            return favorites.shared.getFavoriteStatus(noiseKey)?.peerNostrPublicKey
        } finally {
            directory.identityManagerProvider = previousProvider
        }
    }

    private fun handlerWithContactNames(
        state: ChatState,
        isAppInBackground: () -> Boolean = { false },
        onNotifyPrivateMessage: (String, String, com.bitchat.android.model.BitchatMessage) -> Unit = { _, _, _ -> },
        contactName: (String) -> String?
    ): NostrDirectMessageHandler {
        val application = RuntimeEnvironment.getApplication()
        val dataManager = DataManager(application)
        val seenStore = mock<SeenMessageStore>()
        whenever(seenStore.hasDelivered(any())).thenReturn(true)
        whenever(seenStore.hasBeenReadLocally(any())).thenReturn(false)
        return NostrDirectMessageHandler(
            application = application,
            state = state,
            privateChatManager = PrivateChatManager(
                state = state,
                messageManager = MessageManager(state),
                dataManager = dataManager,
                noiseSessionDelegate = mock<NoiseSessionDelegate>(),
                strings = EnglishStrings
            ),
            updateDeliveryStatus = { _, _, _ -> },
            scope = scope,
            repo = GeohashRepository(application, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { seenStore },
            contactNameProvider = contactName,
            nostrTransportProvider = { mock<NostrTransport>() },
            isAppInBackground = isAppInBackground,
            onNotifyPrivateMessage = onNotifyPrivateMessage
        )
    }

    private fun textGiftWrap(messageId: String, recipient: NostrIdentity): NostrEvent {
        val now = (System.currentTimeMillis() / 1000).toInt()
        return privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = "hello",
                    messageID = messageId
                )
            ),
            sender = NostrIdentity.generate(),
            recipient = recipient,
            rumorCreatedAt = now - 60,
            giftWrapCreatedAt = now - 5
        )
    }

    private fun waitForMessage(state: ChatState, messageId: String) {
        kotlinx.coroutines.runBlocking {
            withTimeout(5_000) {
                while (state.getPrivateChatsValue().values.flatten().none { it.id == messageId }) {
                    delay(10)
                }
            }
        }
    }

    private fun privateMessageGiftWrap(
        content: String,
        sender: NostrIdentity,
        recipient: NostrIdentity,
        rumorCreatedAt: Int,
        giftWrapCreatedAt: Int
    ): NostrEvent {
        val rumorBase = NostrEvent(
            pubkey = sender.publicKeyHex,
            createdAt = rumorCreatedAt,
            kind = NostrKind.DIRECT_MESSAGE,
            tags = listOf(listOf("p", recipient.publicKeyHex)),
            content = content
        )
        val rumor = rumorBase.copy(id = rumorBase.computeEventIdHex())
        val sealContent = NostrCrypto.encryptNIP44(
            plaintext = gson.toJson(rumor),
            recipientPublicKeyHex = recipient.publicKeyHex,
            senderPrivateKeyHex = sender.privateKeyHex
        )
        val seal = NostrEvent(
            pubkey = sender.publicKeyHex,
            createdAt = giftWrapCreatedAt,
            kind = NostrKind.SEAL,
            tags = emptyList(),
            content = sealContent
        ).sign(sender.privateKeyHex)

        val (wrapPrivateKey, wrapPublicKey) = NostrCrypto.generateKeyPair()
        val giftWrapContent = NostrCrypto.encryptNIP44(
            plaintext = gson.toJson(seal),
            recipientPublicKeyHex = recipient.publicKeyHex,
            senderPrivateKeyHex = wrapPrivateKey
        )
        return NostrEvent(
            pubkey = wrapPublicKey,
            createdAt = giftWrapCreatedAt,
            kind = NostrKind.GIFT_WRAP,
            tags = listOf(listOf("p", recipient.publicKeyHex)),
            content = giftWrapContent
        ).sign(wrapPrivateKey)
    }
}
