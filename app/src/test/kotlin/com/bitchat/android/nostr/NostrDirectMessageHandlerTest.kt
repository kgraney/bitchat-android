package com.bitchat.android.nostr

import android.content.Context
import android.os.Build
import com.bitchat.android.crypto.NostrBindingProof
import com.bitchat.android.favorites.FavoriteControlMessage
import com.bitchat.android.favorites.FavoritesPersistenceService
import com.bitchat.android.services.AppStateStore
import com.bitchat.android.services.ConversationRepository
import com.bitchat.android.services.InMemoryConversationStorageCipher
import com.bitchat.android.services.SeenMessageStore
import com.bitchat.android.ui.ChatState
import com.bitchat.android.ui.DataManager
import com.bitchat.android.ui.MessageManager
import com.bitchat.android.ui.NoiseSessionDelegate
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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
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
        FavoritesPersistenceService.initializeForTest(
            RuntimeEnvironment.getApplication().getSharedPreferences(
                "nostr-dm-favs-${UUID.randomUUID()}",
                Context.MODE_PRIVATE
            )
        )
    }

    @After
    fun tearDown() {
        FavoritesPersistenceService.resetForTest()
        AppStateStore.clear()
        AppStateStore.setConversationRepositoryForTest(null)
        conversationRepository.closeForTest()
        RuntimeEnvironment.getApplication()
            .deleteDatabase(conversationDatabaseName)
        scope.cancel()
        Dispatchers.resetMain()
    }

    @Test
    fun `private messages use authenticated rumor time instead of randomized gift wrap time`() {
        val application = RuntimeEnvironment.getApplication()
        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(application)
        val messageManager = MessageManager(state)
        val privateChatManager = PrivateChatManager(
            state = state,
            messageManager = messageManager,
            dataManager = dataManager,
            noiseSessionDelegate = mock<NoiseSessionDelegate>()
        )
        val seenStore = mock<SeenMessageStore>()
        whenever(seenStore.hasDelivered(any())).thenReturn(true)
        whenever(seenStore.hasBeenReadLocally(any())).thenReturn(false)
        val handler = NostrDirectMessageHandler(
            application = application,
            state = state,
            privateChatManager = privateChatManager,
            updateDeliveryStatus = { _, _ -> },
            scope = scope,
            repo = GeohashRepository(application, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { seenStore }
        )
        val sender = NostrIdentity.generate()
        val recipient = NostrIdentity.generate()
        val now = (System.currentTimeMillis() / 1000).toInt()
        val firstRumorTime = now - 120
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
            giftWrapCreatedAt = now - 5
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
    fun `blocked geohash sender gets no delivery ack`() {
        val application = RuntimeEnvironment.getApplication()
        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(application)
        val privateChatManager = PrivateChatManager(
            state = state,
            messageManager = MessageManager(state),
            dataManager = dataManager,
            noiseSessionDelegate = mock<NoiseSessionDelegate>()
        )
        val seenStore = mock<SeenMessageStore>()
        val handler = NostrDirectMessageHandler(
            application = application,
            state = state,
            privateChatManager = privateChatManager,
            updateDeliveryStatus = { _, _ -> },
            scope = scope,
            repo = GeohashRepository(application, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { seenStore }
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
    fun `nostr favorite notification rejects spoofing, noise-key hijack, forged bundles, and geohash DMs`() {
        val application = RuntimeEnvironment.getApplication()
        val state = ChatState(scope).apply { setNickname("recipient") }
        val dataManager = DataManager(application)
        val privateChatManager = PrivateChatManager(
            state = state,
            messageManager = MessageManager(state),
            dataManager = dataManager,
            noiseSessionDelegate = mock<NoiseSessionDelegate>()
        )
        val seenStore = mock<SeenMessageStore>()
        whenever(seenStore.hasDelivered(any())).thenReturn(true)
        whenever(seenStore.hasBeenReadLocally(any())).thenReturn(false)
        val handler = NostrDirectMessageHandler(
            application = application,
            state = state,
            privateChatManager = privateChatManager,
            updateDeliveryStatus = { _, _ -> },
            scope = scope,
            repo = GeohashRepository(application, state, dataManager, scope),
            dataManager = dataManager,
            seenStoreProvider = { seenStore }
        )

        val recipient = NostrIdentity.generate()
        val victim = NostrIdentity.generate()
        val attacker = NostrIdentity.generate()
        val victimNoiseKey = ByteArray(32) { 0x2A }
        val victimSigningKey = ByteArray(32) { 0x3B }
        val now = (System.currentTimeMillis() / 1000).toInt()

        FavoritesPersistenceService.shared.updateFavoriteStatus(victimNoiseKey, "victim", isFavorite = true)
        FavoritesPersistenceService.shared.updateNostrPublicKey(victimNoiseKey, victim.npub)

        // 1. Attacker sends legacy 2-field [FAVORITED]:<victim.npub> -> must be rejected.
        val spoofedLegacy = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = "[FAVORITED]:${victim.npub}",
                    messageID = "spoof-legacy"
                )
            ),
            sender = attacker,
            recipient = recipient,
            rumorCreatedAt = now - 60,
            giftWrapCreatedAt = now - 5
        )
        handler.onGiftWrap(spoofedLegacy, "", recipient)
        assertFalse(FavoritesPersistenceService.shared.getFavoriteStatus(victimNoiseKey)!!.theyFavoritedUs)
        assertEquals(victim.npub, FavoritesPersistenceService.shared.findNostrPubkey(victimNoiseKey))

        // 2. Attacker signs a valid 5-field bundle with attacker's key naming victimNoiseKey -> must NOT hijack victim's npub.
        val hijackBundle = FavoriteControlMessage.encodeSigned(
            isFavorite = true,
            npub = attacker.npub,
            noisePublicKey = victimNoiseKey,
            signingPublicKey = victimSigningKey,
            nostrPrivateKeyHex = attacker.privateKeyHex
        )
        val hijackWrap = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = hijackBundle,
                    messageID = "hijack-noise-key"
                )
            ),
            sender = attacker,
            recipient = recipient,
            rumorCreatedAt = now - 50,
            giftWrapCreatedAt = now - 5
        )
        handler.onGiftWrap(hijackWrap, "", recipient)
        assertFalse(FavoritesPersistenceService.shared.getFavoriteStatus(victimNoiseKey)!!.theyFavoritedUs)
        assertEquals(victim.npub, FavoritesPersistenceService.shared.findNostrPubkey(victimNoiseKey))

        // 3. Geohash DM from known victim with valid signed bundle -> must be rejected.
        val victimSignedBundle = FavoriteControlMessage.encodeSigned(
            isFavorite = true,
            npub = victim.npub,
            noisePublicKey = victimNoiseKey,
            signingPublicKey = victimSigningKey,
            nostrPrivateKeyHex = victim.privateKeyHex
        )
        val geoWrap = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = victimSignedBundle,
                    messageID = "geo-fav"
                )
            ),
            sender = victim,
            recipient = recipient,
            rumorCreatedAt = now - 40,
            giftWrapCreatedAt = now - 5
        )
        handler.onGiftWrap(geoWrap, "zzzzzz", recipient)
        assertFalse(FavoritesPersistenceService.shared.getFavoriteStatus(victimNoiseKey)!!.theyFavoritedUs)

        // 4. Forged 5-field bundle from victim -> must be rejected.
        val forgedSig = NostrBindingProof.signBinding(victimNoiseKey, victimSigningKey, victim.privateKeyHex)!!
            .also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        val forgedBundle = NostrBindingProof.encodeSignedFavoritePayload(
            victim.npub,
            victimNoiseKey,
            victimSigningKey,
            forgedSig
        )
        val forgedWrap = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = forgedBundle,
                    messageID = "forged-fav"
                )
            ),
            sender = victim,
            recipient = recipient,
            rumorCreatedAt = now - 30,
            giftWrapCreatedAt = now - 5
        )
        handler.onGiftWrap(forgedWrap, "", recipient)
        assertFalse(FavoritesPersistenceService.shared.getFavoriteStatus(victimNoiseKey)!!.theyFavoritedUs)

        // 5. Valid signed 5-field bundle from known victim on account DM -> accepted.
        val validWrap = privateMessageGiftWrap(
            content = requireNotNull(
                NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = victimSignedBundle,
                    messageID = "valid-fav"
                )
            ),
            sender = victim,
            recipient = recipient,
            rumorCreatedAt = now - 20,
            giftWrapCreatedAt = now - 5
        )
        handler.onGiftWrap(validWrap, "", recipient)
        assertTrue(FavoritesPersistenceService.shared.getFavoriteStatus(victimNoiseKey)!!.theyFavoritedUs)
        assertEquals(victim.npub, FavoritesPersistenceService.shared.findNostrPubkey(victimNoiseKey))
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
