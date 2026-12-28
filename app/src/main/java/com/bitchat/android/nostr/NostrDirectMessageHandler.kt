package com.bitchat.android.nostr

import com.bitchat.android.ui.appStrings
import com.bitchat.android.ui.notice
import android.app.Application
import android.util.Log
import com.bitchat.android.favorites.FavoriteControlMessage
import com.bitchat.android.favorites.FavoritesPersistenceService
import com.bitchat.android.features.file.FileUtils
import com.bitchat.android.model.BitchatFilePacket
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.BitchatMessageType
import com.bitchat.android.model.MessageAuthor
import com.bitchat.android.model.DeliveryStatus
import com.bitchat.android.model.NoisePayloadType
import com.bitchat.android.model.RemoteMediaReference
import com.bitchat.android.service.MeshServiceHolder
import com.bitchat.android.service.notifications.NotificationFocusState
import com.bitchat.android.services.ContactDirectory
import com.bitchat.android.services.SeenMessageStore
import com.bitchat.android.ui.ChatState
import com.bitchat.android.ui.PrivateChatManager
import com.bitchat.android.ui.PrivateMessageOrigin
import com.bitchat.core.NoisePayloadType as CoreNoisePayloadType
import com.bitchat.core.NostrDmDropReasonFfi
import com.bitchat.core.NostrDmInboundActionFfi
import com.bitchat.core.NostrDmInboundContextFfi
import com.bitchat.core.NostrDmPreflightResultFfi
import com.bitchat.core.NostrEventDeduplicator as CoreNostrEventDeduplicator
import com.bitchat.core.nostrDmClassifyDecrypted
import com.bitchat.core.nostrDmIsRecentForNotification
import com.bitchat.core.nostrDmPreflightAndDecrypt
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.Date

class NostrDirectMessageHandler(
    private val application: Application,
    private val state: ChatState,
    private val privateChatManager: PrivateChatManager,
    private val updateDeliveryStatus: (messageID: String, status: DeliveryStatus, senderID: String) -> Unit,
    private val scope: CoroutineScope,
    private val repo: GeohashRepository,
    private val dataManager: com.bitchat.android.services.DataManager,
    private val seenStoreProvider: () -> SeenMessageStore = {
        SeenMessageStore.getInstance(application)
    },
    private val onGroupMessage: (payload: ByteArray) -> Unit = {},
    private val onGroupState: (
        type: NoisePayloadType,
        payload: ByteArray,
        senderPubkeyHex: String
    ) -> Unit = { _, _, _ -> },
    private val contactNameProvider: (String) -> String? = { conversationID ->
        conversationID
            .takeIf(ContactDirectory::isContactConversationID)
            ?.let { ContactDirectory.resolve(it).displayName }
    },
    private val peerInteropStore: NostrPeerInteropStore = NostrPeerInteropStore.shared,
    private val nostrTransportProvider: () -> NostrTransport = {
        NostrTransport.getInstance(application)
    },
    private val clockSeconds: () -> Long = { System.currentTimeMillis() / 1000L },
    private val isAppInBackground: () -> Boolean = NotificationFocusState::isAppInBackground,
    private val myPeerIDProvider: () -> String = {
        MeshServiceHolder.unifiedMeshService?.myPeerID.orEmpty()
    },
    private val onNotifyPrivateMessage: (
        conversationID: String,
        senderNickname: String,
        message: BitchatMessage
    ) -> Unit = { _, _, _ -> },
    private val onNotifyFavorite: (
        conversationID: String,
        senderNickname: String,
        isMutual: Boolean
    ) -> Unit = { _, _, _ -> },
    private val decryptionDispatcher: CoroutineDispatcher? = null,
    private val localContactIdentity: (noisePublicKey: ByteArray) -> LocalContactIdentity = {
        LocalContactIdentity.lookup(application, it)
    },
    private val forgetRelayEvent: (eventId: String) -> Unit = {}
) {
    companion object {
        private const val TAG = "NostrDirectMessageHandler"
        private const val DM_LOOKBACK_SECONDS = 2L * 24L * 60L * 60L
        private val HEX_64_REGEX = Regex("^[0-9a-f]{64}$")
    }

    private val seenStore by lazy(seenStoreProvider)
    private val processingOrderMutex = Mutex()

    // Thread-safe LRU event deduplication backed directly by bitchat-core.
    private val eventDeduplicator = CoreNostrEventDeduplicator(
        com.bitchat.android.util.AppConstants.Nostr.DEFAULT_DEDUP_CAPACITY.toUInt()
    )

    fun onGiftWrap(giftWrap: NostrEvent, geohash: String, identity: NostrIdentity) {
        scope.launch {
            try {
                if (decryptionDispatcher != null) {
                    processingOrderMutex.withLock {
                        processGiftWrap(giftWrap, geohash, identity)
                    }
                } else {
                    processGiftWrap(giftWrap, geohash, identity)
                }
            } catch (e: Exception) {
                Log.e(TAG, "onGiftWrap error: ${e.message}")
            }
        }
    }

    private suspend fun processGiftWrap(
        giftWrap: NostrEvent,
        geohash: String,
        identity: NostrIdentity
    ) {
        val nowSec = clockSeconds()
        val preflight = if (decryptionDispatcher != null) {
            withContext(decryptionDispatcher) {
                nostrDmPreflightAndDecrypt(
                    giftWrap = giftWrap.toCoreEvent(),
                    recipientPrivateKeyHex = identity.privateKeyHex,
                    recipientPubkeyHex = identity.publicKeyHex,
                    dedup = eventDeduplicator,
                    nowSecs = nowSec,
                    rumorLookbackSecs = DM_LOOKBACK_SECONDS
                )
            }
        } else {
            nostrDmPreflightAndDecrypt(
                giftWrap = giftWrap.toCoreEvent(),
                recipientPrivateKeyHex = identity.privateKeyHex,
                recipientPubkeyHex = identity.publicKeyHex,
                dedup = eventDeduplicator,
                nowSecs = nowSec,
                rumorLookbackSecs = DM_LOOKBACK_SECONDS
            )
        }

        val decrypted = when (preflight) {
            is NostrDmPreflightResultFfi.Dropped -> {
                Log.v(TAG, "Dropped gift wrap in preflight: ${preflight.reason}")
                // Our clock may be the wrong one; accept the message again once it is corrected.
                if (preflight.reason == NostrDmDropReasonFfi.INVALID_OUTER_TIMESTAMP ||
                    preflight.reason == NostrDmDropReasonFfi.IMPLAUSIBLE_RUMOR_TIMESTAMP
                ) {
                    forgetRelayEvent(giftWrap.id)
                }
                return
            }
            is NostrDmPreflightResultFfi.Decrypted -> preflight.message
        }

        val localPubkey = identity.publicKeyHex.lowercase()
        val senderPubkey = decrypted.senderPubkey.lowercase()
        val isSelfCopy = senderPubkey == localPubkey
        val selfCopyPeerPubkey = if (isSelfCopy && geohash.isEmpty()) {
            firstPeerRecipientPubkey(decrypted.rumorTags, localPubkey)
        } else {
            null
        }
        val selfCopyConvKey = selfCopyPeerPubkey?.let { "nostr_${it.take(16)}" }

        val ctx = NostrDmInboundContextFfi(
            localPubkeyHex = localPubkey,
            geohash = geohash.takeIf { it.isNotEmpty() },
            nowSecs = nowSec,
            rumorLookbackSecs = DM_LOOKBACK_SECONDS,
            isSenderBlocked = dataManager.isGeohashUserBlocked(senderPubkey),
            isOwnOutgoingRumor = isSelfCopy && peerInteropStore.isOwnOutgoingRumor(decrypted.rumorId),
            isSelfCopyPeerBlocked = selfCopyPeerPubkey != null && dataManager.isGeohashUserBlocked(selfCopyPeerPubkey),
            isSelfCopyGeohashCollision = selfCopyConvKey != null && GeohashConversationRegistry.get(selfCopyConvKey) != null,
            existingPeerWireMode = selfCopyPeerPubkey?.let { peerInteropStore.mode(it)?.toCore() },
            selfCopyPeerHasFavoriteNoiseKey = selfCopyPeerPubkey != null &&
                runCatching { FavoritesPersistenceService.shared.findNoiseKey(selfCopyPeerPubkey) }.getOrNull() != null
        )

        when (val action = nostrDmClassifyDecrypted(decrypted, ctx)) {
            is NostrDmInboundActionFfi.Drop -> return

            is NostrDmInboundActionFfi.SelfCopyHistory -> {
                peerInteropStore.recordAccountDmAlias(action.peerConvKey, action.peerPubkeyHex)
                action.recordWireMode?.let { mode ->
                    peerInteropStore.recordMode(NostrPeerWireMode.fromCore(mode), action.peerPubkeyHex)
                }
                val conversationID = ContactDirectory.canonicalConversationId(action.peerConvKey)
                val existingMessages = state.getPrivateChatsValue()[conversationID] ?: emptyList()
                if (existingMessages.any { it.id == action.messageId }) return

                val message = BitchatMessage(
                    id = action.messageId,
                    sender = state.getNicknameValue(),
                    content = action.content,
                    type = BitchatMessageType.Message,
                    timestamp = Date(action.rumorTimestampSecs * 1000L),
                    isRelay = false,
                    isPrivate = true,
                    recipientNickname = senderDisplayName(conversationID, action.peerPubkeyHex, geohash = ""),
                    senderPeerID = null,
                    senderNostrPubkey = localPubkey,
                    deliveryStatus = DeliveryStatus.Sent,
                    author = MessageAuthor.Me
                )
                withContext(Dispatchers.Main) {
                    privateChatManager.recordOutgoingCopyDurably(conversationID, message)
                }
            }

            is NostrDmInboundActionFfi.StandardNip17Plaintext -> {
                peerInteropStore.recordMode(NostrPeerWireMode.STANDARD_NIP17_PLAINTEXT, action.senderPubkeyHex)
                peerInteropStore.recordAccountDmAlias(action.convKey, action.senderPubkeyHex)

                val conversationID = ContactDirectory.canonicalConversationId(action.convKey)
                val existingMessages = state.getPrivateChatsValue()[conversationID] ?: emptyList()
                if (existingMessages.any { it.id == action.messageId }) return

                val senderNickname = senderDisplayName(conversationID, action.senderPubkeyHex, geohash = "")
                val message = BitchatMessage(
                    id = action.messageId,
                    sender = senderNickname,
                    content = action.content,
                    type = BitchatMessageType.Message,
                    timestamp = Date(action.rumorTimestampSecs * 1000L),
                    isRelay = false,
                    isPrivate = true,
                    recipientNickname = state.getNicknameValue(),
                    senderPeerID = conversationID,
                    senderNostrPubkey = action.senderPubkeyHex,
                    deliveryStatus = DeliveryStatus.Delivered(
                        to = state.getNicknameValue().ifBlank { "Unknown" },
                        at = Date()
                    )
                )
                val suppressUnread = seenStore.hasBeenReadLocally(action.messageId)
                val admitted = withContext(Dispatchers.Main) {
                    privateChatManager.handleIncomingPrivateMessageDurably(
                        message = message,
                        suppressUnread = suppressUnread,
                        origin = PrivateMessageOrigin.NOSTR
                    )
                }
                if (admitted &&
                    !suppressUnread &&
                    action.recentForNotification &&
                    com.bitchat.android.services.ReactionNotificationPolicy.shouldNotify(
                        message,
                        myPeerIDProvider()
                    )
                ) {
                    onNotifyPrivateMessage(conversationID, senderNickname, message)
                }
            }

            is NostrDmInboundActionFfi.GroupMessage -> {
                peerInteropStore.recordMode(
                    NostrPeerWireMode.fromCore(action.detectedWireMode),
                    action.senderPubkeyHex
                )
                onGroupMessage(action.payload)
            }

            is NostrDmInboundActionFfi.GroupState -> {
                peerInteropStore.recordMode(
                    NostrPeerWireMode.fromCore(action.detectedWireMode),
                    action.senderPubkeyHex
                )
                val androidType = when (action.payloadType) {
                    CoreNoisePayloadType.GROUP_INVITE -> NoisePayloadType.GROUP_INVITE
                    CoreNoisePayloadType.GROUP_KEY_UPDATE -> NoisePayloadType.GROUP_KEY_UPDATE
                    else -> return
                }
                onGroupState(androidType, action.data, action.senderPubkeyHex)
            }

            is NostrDmInboundActionFfi.FavoriteControl -> {
                peerInteropStore.recordMode(
                    NostrPeerWireMode.fromCore(action.detectedWireMode),
                    action.senderPubkeyHex
                )
                peerInteropStore.recordAccountDmAlias(action.convKey, action.senderPubkeyHex)
                repo.putNostrKeyMapping(action.convKey, action.senderPubkeyHex)

                val conversationID = ContactDirectory.canonicalConversationId(action.convKey)
                val senderNickname = senderDisplayName(conversationID, action.senderPubkeyHex, geohash = "")
                val favoriteControl = FavoriteControlMessage.parse(action.content) ?: return
                handleFavoriteControl(
                    rawContent = action.content,
                    control = favoriteControl,
                    conversationID = conversationID,
                    senderNickname = senderNickname,
                    timestamp = Date(action.rumorTimestampSecs * 1000L),
                    senderPubkey = action.senderPubkeyHex,
                    recentForNotification = action.recentForNotification
                )
            }

            is NostrDmInboundActionFfi.PrivateMessage -> {
                val timestamp = Date(action.rumorTimestampSecs * 1000L)
                val effectiveGeohash = action.geohash.orEmpty()
                recordSenderTransportMetadata(
                    convKey = action.convKey,
                    senderPubkey = action.senderPubkeyHex,
                    isGeohashDm = action.isGeohashDm,
                    geohash = effectiveGeohash,
                    timestamp = timestamp,
                    detectedWireMode = action.detectedWireMode
                )

                val conversationID = ContactDirectory.canonicalConversationId(action.convKey)
                val senderNickname = senderDisplayName(conversationID, action.senderPubkeyHex, effectiveGeohash)
                val existingMessages = state.getPrivateChatsValue()[conversationID] ?: emptyList()
                if (existingMessages.any { it.id == action.messageId }) {
                    if (action.shouldEmitAck && !privateChatManager.isPeerBlocked(conversationID)) {
                        sendDeliveryAck(action.messageId, action.senderPubkeyHex, identity, action.isGeohashDm)
                        seenStore.markDelivered(action.messageId)
                    }
                    return
                }

                val type = RemoteMediaReference.messageTypeOf(action.content)
                val message = BitchatMessage(
                    id = action.messageId,
                    sender = senderNickname,
                    content = action.content,
                    type = type,
                    timestamp = timestamp,
                    isRelay = false,
                    isPrivate = true,
                    recipientNickname = state.getNicknameValue(),
                    senderPeerID = conversationID,
                    senderNostrPubkey = action.senderPubkeyHex,
                    deliveryStatus = DeliveryStatus.Delivered(
                        to = state.getNicknameValue().ifBlank { "Unknown" },
                        at = Date()
                    ),
                    wireMessageID = action.messageId.takeIf { type != BitchatMessageType.Message }
                )

                val suppressUnread = seenStore.hasBeenReadLocally(action.messageId)

                val admitted = withContext(Dispatchers.Main) {
                    privateChatManager.handleIncomingPrivateMessageDurably(
                        message = message,
                        suppressUnread = suppressUnread,
                        origin = PrivateMessageOrigin.NOSTR
                    )
                }
                if (!admitted) {
                    if (action.shouldEmitAck &&
                        seenStore.hasDelivered(action.messageId) &&
                        !privateChatManager.isPeerBlocked(conversationID)
                    ) {
                        sendDeliveryAck(action.messageId, action.senderPubkeyHex, identity, action.isGeohashDm)
                    }
                    return
                }

                if (action.shouldEmitAck) {
                    sendDeliveryAck(action.messageId, action.senderPubkeyHex, identity, action.isGeohashDm)
                    seenStore.markDelivered(action.messageId)
                }

                // Asked only now: the chat may have been left while the message was being written.
                val isViewing = !isAppInBackground() &&
                    com.bitchat.android.services.AppStateStore.isViewingPrivateConversation(conversationID)
                if (isViewing && !suppressUnread) {
                    sendReadReceipt(action.messageId, action.senderPubkeyHex, identity, action.isGeohashDm)
                    seenStore.markReadLocally(action.messageId)
                    seenStore.markReadReceiptSent(action.messageId)
                } else if (
                    !suppressUnread &&
                    action.recentForNotification &&
                    com.bitchat.android.services.ReactionNotificationPolicy.shouldNotify(
                        message,
                        myPeerIDProvider()
                    )
                ) {
                    onNotifyPrivateMessage(conversationID, senderNickname, message)
                }
            }

            is NostrDmInboundActionFfi.DeliveryAck -> {
                recordSenderTransportMetadata(
                    convKey = action.convKey,
                    senderPubkey = action.senderPubkeyHex,
                    isGeohashDm = action.isGeohashDm,
                    geohash = geohash,
                    timestamp = Date(decrypted.timestamp * 1000L),
                    detectedWireMode = action.detectedWireMode
                )
                val conversationID = ContactDirectory.canonicalConversationId(action.convKey)
                runCatching {
                    com.bitchat.android.services.MessageRouter
                        .tryGetInstance()
                        ?.onMessageAcknowledged(action.messageId, conversationID)
                }
                withContext(Dispatchers.Main) {
                    updateDeliveryStatus(
                        action.messageId,
                        DeliveryStatus.Delivered(conversationID, Date()),
                        conversationID
                    )
                }
            }

            is NostrDmInboundActionFfi.ReadReceipt -> {
                recordSenderTransportMetadata(
                    convKey = action.convKey,
                    senderPubkey = action.senderPubkeyHex,
                    isGeohashDm = action.isGeohashDm,
                    geohash = geohash,
                    timestamp = Date(decrypted.timestamp * 1000L),
                    detectedWireMode = action.detectedWireMode
                )
                val conversationID = ContactDirectory.canonicalConversationId(action.convKey)
                runCatching {
                    com.bitchat.android.services.MessageRouter
                        .tryGetInstance()
                        ?.onMessageAcknowledged(action.messageId, conversationID)
                }
                withContext(Dispatchers.Main) {
                    updateDeliveryStatus(
                        action.messageId,
                        DeliveryStatus.Read(conversationID, Date()),
                        conversationID
                    )
                }
            }

            is NostrDmInboundActionFfi.FileTransfer -> {
                val timestamp = Date(action.rumorTimestampSecs * 1000L)
                val effectiveGeohash = action.geohash.orEmpty()
                recordSenderTransportMetadata(
                    convKey = action.convKey,
                    senderPubkey = action.senderPubkeyHex,
                    isGeohashDm = action.isGeohashDm,
                    geohash = effectiveGeohash,
                    timestamp = timestamp,
                    detectedWireMode = action.detectedWireMode
                )

                val conversationID = ContactDirectory.canonicalConversationId(action.convKey)
                val senderNickname = senderDisplayName(conversationID, action.senderPubkeyHex, effectiveGeohash)
                val file = BitchatFilePacket(
                    fileName = action.fileName,
                    fileSize = action.fileSize.toLong(),
                    mimeType = action.mimeType,
                    content = action.content
                )
                val validation = FileUtils.validateIncomingFile(file)
                if (validation !is com.bitchat.core.IncomingFileValidationResult.Accepted) {
                    Log.w(TAG, "Dropping invalid Nostr file transfer from $conversationID: $validation")
                    return
                }
                val uniqueMsgId = java.util.UUID.randomUUID().toString().uppercase()
                val savedPath = FileUtils.saveIncomingFile(application, file)
                val message = BitchatMessage(
                    id = uniqueMsgId,
                    sender = senderNickname,
                    content = savedPath,
                    type = FileUtils.messageTypeForMime(file.mimeType),
                    timestamp = timestamp,
                    isRelay = false,
                    isPrivate = true,
                    recipientNickname = state.getNicknameValue(),
                    senderPeerID = conversationID,
                    senderNostrPubkey = action.senderPubkeyHex
                )
                Log.d(TAG, "Saved Nostr encrypted incoming file to $savedPath (msgId=$uniqueMsgId)")
                val admitted = withContext(Dispatchers.Main) {
                    privateChatManager.handleIncomingPrivateMessageDurably(
                        message = message,
                        suppressUnread = false,
                        origin = PrivateMessageOrigin.NOSTR
                    )
                }
                if (!admitted) {
                    FileUtils.deleteStoredMediaPaths(application, listOf(savedPath))
                } else if (nostrDmIsRecentForNotification(action.rumorTimestampSecs, nowSec)) {
                    onNotifyPrivateMessage(conversationID, senderNickname, message)
                }
            }
        }
    }

    private fun recordSenderTransportMetadata(
        convKey: String,
        senderPubkey: String,
        isGeohashDm: Boolean,
        geohash: String,
        timestamp: Date,
        detectedWireMode: com.bitchat.core.NostrPeerWireMode?
    ) {
        if (!isGeohashDm) {
            detectedWireMode?.let {
                peerInteropStore.recordMode(NostrPeerWireMode.fromCore(it), senderPubkey)
            }
            peerInteropStore.recordAccountDmAlias(convKey, senderPubkey)
            repo.putNostrKeyMapping(convKey, senderPubkey)
        } else {
            repo.putNostrKeyMapping(convKey, senderPubkey)
            GeohashAliasRegistry.put(convKey, senderPubkey)
            repo.setConversationGeohash(convKey, geohash)
            GeohashConversationRegistry.set(convKey, geohash)
            val cached = repo.getCachedNickname(senderPubkey)
            if (cached == null) {
                val base = repo.displayNameForNostrPubkeyUI(senderPubkey).substringBefore("#")
                repo.cacheNickname(senderPubkey, base)
            }
            repo.updateParticipant(geohash, senderPubkey, timestamp)
        }
    }

    private fun firstPeerRecipientPubkey(
        rumorTags: List<List<String>>,
        localPubkey: String
    ): String? {
        for (tag in rumorTags) {
            if (tag.size >= 2 && tag[0] == "p") {
                val candidate = tag[1].lowercase()
                if (HEX_64_REGEX.matches(candidate) && candidate != localPubkey) {
                    return candidate
                }
            }
        }
        return null
    }

    private fun senderDisplayName(conversationID: String, senderPubkey: String, geohash: String): String {
        if (geohash.isEmpty()) {
            contactNameProvider(conversationID)?.takeIf { it.isNotBlank() }?.let { return it }
            AccountNostrConversations.shortNpub(senderPubkey)?.let { return it }
        }
        return repo.displayNameForNostrPubkeyUI(senderPubkey)
    }

    private fun sendDeliveryAck(
        messageID: String,
        senderPubkey: String,
        recipientIdentity: NostrIdentity,
        isGeohashDm: Boolean
    ) {
        val nostrTransport = nostrTransportProvider()
        if (isGeohashDm) {
            nostrTransport.sendDeliveryAckGeohash(messageID, senderPubkey, recipientIdentity)
        } else {
            nostrTransport.sendDeliveryAckAccount(messageID, senderPubkey, recipientIdentity)
        }
    }

    private fun sendReadReceipt(
        messageID: String,
        senderPubkey: String,
        recipientIdentity: NostrIdentity,
        isGeohashDm: Boolean
    ) {
        val nostrTransport = nostrTransportProvider()
        if (isGeohashDm) {
            nostrTransport.sendReadReceiptGeohash(messageID, senderPubkey, recipientIdentity)
        } else {
            nostrTransport.sendReadReceiptAccount(messageID, senderPubkey, recipientIdentity)
        }
    }

    private suspend fun handleFavoriteControl(
        rawContent: String,
        control: FavoriteControlMessage,
        conversationID: String,
        senderNickname: String,
        timestamp: Date,
        senderPubkey: String,
        recentForNotification: Boolean
    ): Boolean {
        return try {
            val favs = FavoritesPersistenceService.shared
            val resolvedNoiseKey = favs.findNoiseKey(senderPubkey)
            val existingOwner = favs.findNoiseKey(senderPubkey)
            val targetNoiseForLookup = resolvedNoiseKey ?: control.noisePublicKey
            val existingStoredNpub = targetNoiseForLookup?.let { favs.getFavoriteStatus(it)?.peerNostrPublicKey }
            val localIdentity = targetNoiseForLookup?.let(localContactIdentity)

            val admission = com.bitchat.core.nostrEvaluateInboundFavoriteControl(
                com.bitchat.core.FavoriteControlAdmissionInputFfi(
                    content = rawContent,
                    transport = com.bitchat.core.FavoriteControlTransportFfi.NostrAccountDm(
                        authenticatedSenderPubkeyHex = senderPubkey,
                        resolvedNoisePublicKey = resolvedNoiseKey
                    ),
                    localNoisePublicKey = MeshServiceHolder.unifiedMeshService
                        ?.getStaticNoisePublicKey()
                        ?: ByteArray(32),
                    isSenderBlocked = dataManager.isGeohashUserBlocked(senderPubkey) ||
                        privateChatManager.isPeerBlocked(conversationID),
                    storesLoaded = localIdentity?.storesLoaded ?: true,
                    existingNpubOwnerNoiseKey = existingOwner,
                    existingStoredNostrPubkeyForTarget = existingStoredNpub,
                    isLocallyKnownContact = localIdentity?.isKnown == true,
                    pinnedSigningKey = localIdentity?.pinnedSigningKey,
                    authenticatedNoiseSigningKey = localIdentity?.authenticatedSigningKey
                )
            )
            if (admission !is com.bitchat.core.FavoriteControlAdmissionFfi.Admit) {
                Log.w(TAG, "Rejected Nostr favorite control from ${senderPubkey.take(16)}...: $admission")
                return false
            }

            val noiseKey = admission.noisePublicKey
            val changed = favs.updatePeerFavoritedUs(noiseKey, admission.isFavorite)
            admission.bindNostrNpub?.let { verifiedNpub ->
                favs.updateNostrPublicKey(
                    noiseKey,
                    verifiedNpub,
                    authenticatedOverNoise = admission.authenticatedOverNoise
                )
            }
            if (!changed) return true
            val targetConversationID = ContactDirectory.canonicalConversationId(conversationID)

            val relationship = favs.getFavoriteStatus(noiseKey)
            val displayName = relationship
                ?.peerNickname
                ?.takeUnless { it.equals("Unknown", ignoreCase = true) }
                ?: senderNickname
            val systemMessage = BitchatMessage.appNotice(
                content = control.notice(
                    displayName,
                    weFavoriteThem = relationship?.isFavorite == true,
                    strings = application.appStrings()
                ),
                timestamp = timestamp,
                isPrivate = true,
                senderPeerID = targetConversationID
            )

            val admitted = withContext(Dispatchers.Main) {
                privateChatManager.handleIncomingPrivateMessageDurably(
                    message = systemMessage,
                    suppressUnread = true,
                    origin = PrivateMessageOrigin.NOSTR
                )
            }
            if (admitted && admission.isFavorite && recentForNotification) {
                onNotifyFavorite(
                    targetConversationID,
                    displayName,
                    relationship?.isFavorite == true
                )
            }
            admitted
        } catch (e: Exception) {
            Log.w(TAG, "Failed to handle Nostr favorite notification: ${e.message}")
            false
        }
    }
}
