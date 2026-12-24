package com.bitchat.android.nostr

import android.content.Context
import android.util.Log
import com.bitchat.android.favorites.FavoriteControlMessage
import com.bitchat.android.model.NoisePayloadType
import com.bitchat.android.model.ReadReceipt
import com.bitchat.android.services.ContactDirectory
import com.bitchat.android.services.ContactIdentityResolver
import com.bitchat.core.EnvelopeFormat as CoreEnvelopeFormat
import com.bitchat.core.OutboundDmChannelFfi
import com.bitchat.core.OutboundDmPlanFfi
import com.bitchat.core.StandardRumorClock
import com.bitchat.core.nostrDmPlanOutboundControl
import com.bitchat.core.nostrDmPlanOutboundDm
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Nostr transport for offline private messages and receipts.
 *
 * Supports BitChat legacy `v2:` envelopes, BitChat NIP-44 v2 envelopes (`bitchat1:` inside
 * NIP-44 v2), and standard NIP-17 plaintext DMs (`standardNIP17Plaintext`) with kind-10050
 * recipient relay lookup and fan-out.
 */
class NostrTransport internal constructor(
    private val context: Context,
    // BLE short peer ID embedded in favorites (recipient-addressed) envelopes.
    // Geohash envelopes never carry it (see NostrEmbeddedBitChat).
    @Volatile
    var senderPeerID: String = "",
    private val peerInteropStore: NostrPeerInteropStore = NostrPeerInteropStore.shared,
    private val accountIdentityProvider: () -> NostrIdentity? = {
        NostrIdentityBridge.getCurrentNostrIdentity(context)
    },
    private val geohashIdentityProvider: (String) -> NostrIdentity = { geohash ->
        NostrIdentityBridge.deriveIdentity(geohash, context)
    },
    private val dmRelayResolverProvider: () -> DmRelayListResolver = {
        DmRelayListResolver.getInstance(context)
    },
    private val accountEventSender: (NostrEvent, List<String>) -> Unit = { event, extraRelays ->
        NostrRelayManager.registerPendingGiftWrap(event.id)
        NostrRelayManager.getInstance(context).sendEventToDirectMessageRelays(
            event,
            extraRelays,
            ttlMs = com.bitchat.android.util.AppConstants.Router.OUTBOX_MESSAGE_TTL_MS
        )
    },
    /** Sends an already-dispatched event to recipient inbox relays only (no default relays). */
    private val accountInboxEventSender: (NostrEvent, List<String>) -> Unit = { event, inboxRelays ->
        NostrRelayManager.getInstance(context).sendEventToInboxRelays(
            event,
            inboxRelays,
            ttlMs = com.bitchat.android.util.AppConstants.Router.OUTBOX_MESSAGE_TTL_MS
        )
    },
    private val geohashEventSender: (NostrEvent) -> Unit = { event ->
        NostrRelayManager.registerPendingGiftWrap(event.id)
        NostrRelayManager.getInstance(context).sendEvent(
            event,
            ttlMs = com.bitchat.android.util.AppConstants.Router.OUTBOX_MESSAGE_TTL_MS
        )
    },
    private val nowSeconds: () -> Int = { (System.currentTimeMillis() / 1000).toInt() },
    dispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    constructor(context: Context, senderPeerID: String = "") : this(
        context = context,
        senderPeerID = senderPeerID,
        peerInteropStore = NostrPeerInteropStore.shared
    )

    companion object {
        private const val TAG = "NostrTransport"
        private const val READ_ACK_INTERVAL = com.bitchat.android.util.AppConstants.Nostr.READ_ACK_INTERVAL_MS
        private const val MAX_TRACKED_RUMOR_TIMES = 64

        @Volatile
        private var INSTANCE: NostrTransport? = null

        fun tryGetInstance(): NostrTransport? = INSTANCE

        fun getInstance(context: Context): NostrTransport {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: NostrTransport(context.applicationContext).also { INSTANCE = it }
            }
        }
    }

    private data class QueuedRead(
        val receipt: ReadReceipt,
        val peerID: String
    )

    private val readQueue = ConcurrentLinkedQueue<QueuedRead>()
    private val isSendingReadAcks = AtomicBoolean(false)
    private val panicGeneration = AtomicLong(0L)
    private val transportScope = CoroutineScope(dispatcher + SupervisorJob())

    val myPeerID: String get() = senderPeerID

    fun sendPrivateMessage(
        content: String,
        to: String,
        recipientNickname: String,
        messageID: String
    ) {
        val generation = panicGeneration.get()
        transportScope.launch {
            try {
                if (panicGeneration.get() != generation) return@launch
                val recipientNostrPubkey = resolveNostrPublicKey(to)
                if (recipientNostrPubkey == null) {
                    Log.w(TAG, "No Nostr public key found for peerID: $to")
                    return@launch
                }

                val senderIdentity = accountIdentityProvider()
                if (senderIdentity == null) {
                    Log.e(TAG, "No Nostr identity available")
                    return@launch
                }

                val recipientHex = ContactIdentityResolver.nostrPubkeyHex(recipientNostrPubkey)
                if (recipientHex == null) {
                    Log.e(TAG, "NostrTransport: recipient key is not a valid Nostr pubkey")
                    return@launch
                }

                val mode = peerInteropStore.mode(recipientHex)
                val recipientPeerIDForEmbed = try {
                    com.bitchat.android.favorites.FavoritesPersistenceService.shared
                        .findPeerIDForNostrPubkey(recipientNostrPubkey)
                } catch (_: Exception) {
                    null
                }
                when (
                    val plan = nostrDmPlanOutboundDm(
                        channel = OutboundDmChannelFfi.ACCOUNT,
                        peerWireMode = mode?.toCore(),
                        content = content,
                        hasFavoriteMeshRecipient = !recipientPeerIDForEmbed.isNullOrBlank()
                    )
                ) {
                    OutboundDmPlanFfi.RejectOversizedPlaintext -> {
                        Log.w(TAG, "Plain NIP-17 message exceeds ${NostrProtocol.MAX_STANDARD_NIP17_PLAINTEXT_BYTES} bytes; not sent")
                        return@launch
                    }
                    OutboundDmPlanFfi.SuppressForStandardNip17 -> return@launch
                    is OutboundDmPlanFfi.SendStandardNip17 -> {
                        if (panicGeneration.get() != generation) return@launch
                        sendStandardNip17Plaintext(content, recipientHex, senderIdentity)
                        return@launch
                    }
                    is OutboundDmPlanFfi.SendBitChatEmbedded -> {
                        if (recipientPeerIDForEmbed.isNullOrBlank()) {
                            Log.e(TAG, "NostrTransport: no peerID stored for recipient npub; cannot embed PM")
                            return@launch
                        }
                        val embedded = NostrEmbeddedBitChat.encodePMForNostr(
                            content = content,
                            messageID = messageID,
                            recipientPeerID = recipientPeerIDForEmbed,
                            senderPeerID = senderPeerID
                        )
                        if (embedded == null) {
                            Log.e(TAG, "NostrTransport: failed to embed PM packet")
                            return@launch
                        }
                        val format = plan.format.toAndroidEnvelopeFormat()
                        val giftWraps = NostrProtocol.createBitchatPrivateMessage(
                            content = embedded,
                            recipientPubkey = recipientHex,
                            senderIdentity = senderIdentity,
                            preferredFormat = format
                        )
                        if (panicGeneration.get() != generation) return@launch
                        dispatchAccountEvents(giftWraps, recipientHex, lookupRelays = plan.lookupInboxRelays)
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Failed to send private message via Nostr: ${e.message}")
            }
        }
    }

    /**
     * Sends an account-identity DM directly to a 64-hex Nostr pubkey without requiring a local
     * Noise key or favorite record (e.g. replying to external Damus/Amethyst/Primal NIP-17 users).
     */
    fun sendAccountDirectMessage(
        content: String,
        recipientPubkeyHex: String,
        messageID: String
    ) {
        val generation = panicGeneration.get()
        transportScope.launch {
            try {
                if (panicGeneration.get() != generation) return@launch
                val recipientHex = ContactIdentityResolver.nostrPubkeyHex(recipientPubkeyHex) ?: return@launch
                val senderIdentity = accountIdentityProvider()
                if (senderIdentity == null) {
                    Log.e(TAG, "No Nostr identity available for account DM")
                    return@launch
                }

                val mode = peerInteropStore.mode(recipientHex)
                when (
                    val plan = nostrDmPlanOutboundDm(
                        channel = OutboundDmChannelFfi.ACCOUNT,
                        peerWireMode = mode?.toCore(),
                        content = content,
                        hasFavoriteMeshRecipient = false
                    )
                ) {
                    OutboundDmPlanFfi.RejectOversizedPlaintext -> {
                        Log.w(TAG, "Plain NIP-17 message exceeds ${NostrProtocol.MAX_STANDARD_NIP17_PLAINTEXT_BYTES} bytes; not sent")
                        return@launch
                    }
                    OutboundDmPlanFfi.SuppressForStandardNip17 -> return@launch
                    is OutboundDmPlanFfi.SendStandardNip17 -> {
                        if (panicGeneration.get() != generation) return@launch
                        sendStandardNip17Plaintext(content, recipientHex, senderIdentity)
                        return@launch
                    }
                    is OutboundDmPlanFfi.SendBitChatEmbedded -> {
                        val embedded = NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                            content = content,
                            messageID = messageID
                        )
                        if (embedded == null) {
                            Log.e(TAG, "NostrTransport: failed to embed account DM packet")
                            return@launch
                        }
                        val format = plan.format.toAndroidEnvelopeFormat()
                        val giftWraps = NostrProtocol.createBitchatPrivateMessage(
                            content = embedded,
                            recipientPubkey = recipientHex,
                            senderIdentity = senderIdentity,
                            preferredFormat = format
                        )
                        if (panicGeneration.get() != generation) return@launch
                        dispatchAccountEvents(giftWraps, recipientHex, lookupRelays = plan.lookupInboxRelays)
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Failed to send account DM via Nostr: ${e.message}")
            }
        }
    }

    fun sendReadReceipt(receipt: ReadReceipt, to: String) {
        readQueue.offer(QueuedRead(receipt, to))
        processReadQueueIfNeeded()
    }

    private fun processReadQueueIfNeeded() {
        if (readQueue.isEmpty()) return
        if (!isSendingReadAcks.compareAndSet(false, true)) return
        sendNextReadAck(panicGeneration.get())
    }

    private fun sendNextReadAck(generation: Long) {
        if (panicGeneration.get() != generation) return
        val item = readQueue.poll()
        if (item == null) {
            if (panicGeneration.get() == generation) {
                isSendingReadAcks.set(false)
                if (!readQueue.isEmpty()) {
                    processReadQueueIfNeeded()
                }
            }
            return
        }

        transportScope.launch {
            try {
                if (panicGeneration.get() != generation) return@launch
                val recipientNostrPubkey = resolveNostrPublicKey(item.peerID)
                if (recipientNostrPubkey == null) {
                    Log.w(TAG, "No Nostr public key found for read receipt to: ${item.peerID}")
                    scheduleNextReadAck(generation)
                    return@launch
                }

                val senderIdentity = accountIdentityProvider()
                if (senderIdentity == null) {
                    Log.e(TAG, "No Nostr identity available for read receipt")
                    scheduleNextReadAck(generation)
                    return@launch
                }

                val recipientHex = ContactIdentityResolver.nostrPubkeyHex(recipientNostrPubkey)
                if (recipientHex == null) {
                    scheduleNextReadAck(generation)
                    return@launch
                }

                val mode = peerInteropStore.mode(recipientHex)
                val controlPlan = nostrDmPlanOutboundControl(
                    channel = OutboundDmChannelFfi.ACCOUNT,
                    peerWireMode = mode?.toCore(),
                    hasFavoriteMeshRecipient = true
                ) as? OutboundDmPlanFfi.SendBitChatEmbedded ?: run {
                    scheduleNextReadAck(generation)
                    return@launch
                }

                val ack = NostrEmbeddedBitChat.encodeAckForNostr(
                    type = NoisePayloadType.READ_RECEIPT,
                    messageID = item.receipt.originalMessageID,
                    recipientPeerID = item.peerID,
                    senderPeerID = senderPeerID
                )
                if (ack == null) {
                    Log.e(TAG, "NostrTransport: failed to embed READ ack")
                    scheduleNextReadAck(generation)
                    return@launch
                }

                val format = controlPlan.format.toAndroidEnvelopeFormat()
                val giftWraps = NostrProtocol.createBitchatPrivateMessage(
                    content = ack,
                    recipientPubkey = recipientHex,
                    senderIdentity = senderIdentity,
                    preferredFormat = format
                )
                if (panicGeneration.get() != generation) return@launch
                dispatchAccountEvents(giftWraps, recipientHex, lookupRelays = controlPlan.lookupInboxRelays)
                scheduleNextReadAck(generation)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Failed to send read receipt via Nostr: ${e.message}")
                scheduleNextReadAck(generation)
            }
        }
    }

    private fun scheduleNextReadAck(generation: Long) {
        if (panicGeneration.get() != generation) return
        transportScope.launch {
            delay(READ_ACK_INTERVAL)
            if (panicGeneration.get() != generation) return@launch
            isSendingReadAcks.set(false)
            processReadQueueIfNeeded()
        }
    }

    internal fun currentFavoriteNotificationSenderPubkeyHex(): String? =
        try {
            accountIdentityProvider()?.publicKeyHex?.lowercase()
        } catch (_: Exception) {
            null
        }

    internal fun resolveFavoriteNotificationNpub(peerID: String): String? =
        try {
            resolveNostrPublicKey(peerID)
        } catch (_: Exception) {
            null
        }

    fun sendFavoriteNotification(to: String, isFavorite: Boolean) {
        sendFavoriteNotification(
            to = to,
            isFavorite = isFavorite,
            recipientNpubOverride = null,
            expectedSenderPubkeyHex = null,
            customFavoritePayload = null
        )
    }

    fun sendFavoriteNotification(
        to: String,
        isFavorite: Boolean,
        recipientNpubOverride: String? = null,
        expectedSenderPubkeyHex: String? = null,
        customFavoritePayload: String? = null
    ) {
        val generation = panicGeneration.get()
        transportScope.launch {
            try {
                if (panicGeneration.get() != generation) return@launch
                val recipientNostrPubkey = recipientNpubOverride?.takeIf { it.isNotBlank() }
                    ?: resolveNostrPublicKey(to)
                if (recipientNostrPubkey == null) {
                    Log.w(TAG, "No Nostr public key found for favorite notification to: $to")
                    return@launch
                }

                val senderIdentity = accountIdentityProvider()
                if (senderIdentity == null) {
                    Log.e(TAG, "No Nostr identity available for favorite notification")
                    return@launch
                }
                if (expectedSenderPubkeyHex != null &&
                    !senderIdentity.publicKeyHex.equals(expectedSenderPubkeyHex, ignoreCase = true)
                ) {
                    Log.w(TAG, "Dropping favorite notification bound to rotated sender identity")
                    return@launch
                }

                val recipientHex = ContactIdentityResolver.nostrPubkeyHex(recipientNostrPubkey) ?: return@launch
                val mode = peerInteropStore.mode(recipientHex)
                val controlPlan = nostrDmPlanOutboundControl(
                    channel = OutboundDmChannelFfi.ACCOUNT,
                    peerWireMode = mode?.toCore(),
                    hasFavoriteMeshRecipient = true
                ) as? OutboundDmPlanFfi.SendBitChatEmbedded ?: return@launch

                val content = if (isFavorite && !customFavoritePayload.isNullOrBlank()) {
                    customFavoritePayload
                } else {
                    FavoriteControlMessage.encode(isFavorite, senderIdentity.npub)
                }
                val embedded = NostrEmbeddedBitChat.encodePMForNostr(
                    content = content,
                    messageID = UUID.randomUUID().toString(),
                    recipientPeerID = to,
                    senderPeerID = senderPeerID
                )
                if (embedded == null) {
                    Log.e(TAG, "NostrTransport: failed to embed favorite notification")
                    return@launch
                }

                val format = controlPlan.format.toAndroidEnvelopeFormat()
                val giftWraps = NostrProtocol.createBitchatPrivateMessage(
                    content = embedded,
                    recipientPubkey = recipientHex,
                    senderIdentity = senderIdentity,
                    preferredFormat = format
                )
                if (panicGeneration.get() != generation) return@launch
                dispatchAccountEvents(giftWraps, recipientHex, lookupRelays = controlPlan.lookupInboxRelays)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Failed to send favorite notification via Nostr: ${e.message}")
            }
        }
    }

    fun sendDeliveryAck(messageID: String, to: String) {
        transportScope.launch {
            try {
                val recipientNostrPubkey = resolveNostrPublicKey(to)
                if (recipientNostrPubkey == null) {
                    Log.w(TAG, "No Nostr public key found for delivery ack to: $to")
                    return@launch
                }

                val senderIdentity = accountIdentityProvider()
                if (senderIdentity == null) {
                    Log.e(TAG, "No Nostr identity available for delivery ack")
                    return@launch
                }

                val recipientHex = ContactIdentityResolver.nostrPubkeyHex(recipientNostrPubkey) ?: return@launch
                val mode = peerInteropStore.mode(recipientHex)
                val controlPlan = nostrDmPlanOutboundControl(
                    channel = OutboundDmChannelFfi.ACCOUNT,
                    peerWireMode = mode?.toCore(),
                    hasFavoriteMeshRecipient = true
                ) as? OutboundDmPlanFfi.SendBitChatEmbedded ?: return@launch

                val ack = NostrEmbeddedBitChat.encodeAckForNostr(
                    type = NoisePayloadType.DELIVERED,
                    messageID = messageID,
                    recipientPeerID = to,
                    senderPeerID = senderPeerID
                )
                if (ack == null) {
                    Log.e(TAG, "NostrTransport: failed to embed DELIVERED ack")
                    return@launch
                }

                val format = controlPlan.format.toAndroidEnvelopeFormat()
                val giftWraps = NostrProtocol.createBitchatPrivateMessage(
                    content = ack,
                    recipientPubkey = recipientHex,
                    senderIdentity = senderIdentity,
                    preferredFormat = format
                )
                dispatchAccountEvents(giftWraps, recipientHex, lookupRelays = controlPlan.lookupInboxRelays)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to send delivery ack via Nostr: ${e.message}")
            }
        }
    }

    /**
     * Account-mailbox delivery ACK (used by [NostrDirectMessageHandler] when `geohash.isEmpty()`).
     * Respects [NostrPeerInteropStore] wire mode and suppresses ACKs for `STANDARD_NIP17_PLAINTEXT`.
     */
    fun sendDeliveryAckAccount(
        messageID: String,
        toRecipientHex: String,
        fromIdentity: NostrIdentity
    ) {
        transportScope.launch {
            try {
                val recipientHex = ContactIdentityResolver.nostrPubkeyHex(toRecipientHex) ?: return@launch
                val mode = peerInteropStore.mode(recipientHex)
                val controlPlan = nostrDmPlanOutboundControl(
                    channel = OutboundDmChannelFfi.ACCOUNT,
                    peerWireMode = mode?.toCore(),
                    hasFavoriteMeshRecipient = false
                ) as? OutboundDmPlanFfi.SendBitChatEmbedded ?: return@launch

                val embedded = NostrEmbeddedBitChat.encodeAckForNostrNoRecipient(
                    type = NoisePayloadType.DELIVERED,
                    messageID = messageID
                ) ?: return@launch

                val format = controlPlan.format.toAndroidEnvelopeFormat()
                val giftWraps = NostrProtocol.createBitchatPrivateMessage(
                    content = embedded,
                    recipientPubkey = recipientHex,
                    senderIdentity = fromIdentity,
                    preferredFormat = format
                )
                dispatchAccountEvents(giftWraps, recipientHex, lookupRelays = controlPlan.lookupInboxRelays)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to send account delivery ack: ${e.message}")
            }
        }
    }

    /**
     * Account-mailbox read receipt (used by [NostrDirectMessageHandler] when `geohash.isEmpty()`).
     * Respects [NostrPeerInteropStore] wire mode and suppresses receipts for `STANDARD_NIP17_PLAINTEXT`.
     */
    fun sendReadReceiptAccount(
        messageID: String,
        toRecipientHex: String,
        fromIdentity: NostrIdentity
    ) {
        transportScope.launch {
            try {
                val recipientHex = ContactIdentityResolver.nostrPubkeyHex(toRecipientHex) ?: return@launch
                val mode = peerInteropStore.mode(recipientHex)
                val controlPlan = nostrDmPlanOutboundControl(
                    channel = OutboundDmChannelFfi.ACCOUNT,
                    peerWireMode = mode?.toCore(),
                    hasFavoriteMeshRecipient = false
                ) as? OutboundDmPlanFfi.SendBitChatEmbedded ?: return@launch

                val embedded = NostrEmbeddedBitChat.encodeAckForNostrNoRecipient(
                    type = NoisePayloadType.READ_RECEIPT,
                    messageID = messageID
                ) ?: return@launch

                val format = controlPlan.format.toAndroidEnvelopeFormat()
                val giftWraps = NostrProtocol.createBitchatPrivateMessage(
                    content = embedded,
                    recipientPubkey = recipientHex,
                    senderIdentity = fromIdentity,
                    preferredFormat = format
                )
                dispatchAccountEvents(giftWraps, recipientHex, lookupRelays = controlPlan.lookupInboxRelays)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to send account read receipt: ${e.message}")
            }
        }
    }

    // MARK: - Geohash ACK helpers (strictly per-geohash identity, legacy v2)

    fun sendDeliveryAckGeohash(
        messageID: String,
        toRecipientHex: String,
        fromIdentity: NostrIdentity
    ) {
        transportScope.launch {
            try {
                val embedded = NostrEmbeddedBitChat.encodeAckForNostrNoRecipient(
                    type = NoisePayloadType.DELIVERED,
                    messageID = messageID
                ) ?: return@launch

                val giftWraps = NostrProtocol.createPrivateMessage(
                    content = embedded,
                    recipientPubkey = toRecipientHex,
                    senderIdentity = fromIdentity,
                    format = NostrProtocol.EnvelopeFormat.LEGACY_V2
                )
                giftWraps.forEach(geohashEventSender)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to send geohash delivery ack: ${e.message}")
            }
        }
    }

    fun sendReadReceiptGeohash(
        messageID: String,
        toRecipientHex: String,
        fromIdentity: NostrIdentity
    ) {
        transportScope.launch {
            try {
                val embedded = NostrEmbeddedBitChat.encodeAckForNostrNoRecipient(
                    type = NoisePayloadType.READ_RECEIPT,
                    messageID = messageID
                ) ?: return@launch

                val giftWraps = NostrProtocol.createPrivateMessage(
                    content = embedded,
                    recipientPubkey = toRecipientHex,
                    senderIdentity = fromIdentity,
                    format = NostrProtocol.EnvelopeFormat.LEGACY_V2
                )
                giftWraps.forEach(geohashEventSender)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to send geohash read receipt: ${e.message}")
            }
        }
    }

    // MARK: - Geohash DMs (per-geohash identity)

    fun sendPrivateMessageGeohash(
        content: String,
        toRecipientHex: String,
        messageID: String,
        sourceGeohash: String? = null
    ) {
        val geohash = sourceGeohash ?: run {
            val selected = try {
                com.bitchat.android.geohash.LocationChannelManager.getInstance(context).selectedChannel.value
            } catch (_: Exception) {
                null
            }
            if (selected !is com.bitchat.android.geohash.ChannelID.Location) {
                Log.w(TAG, "NostrTransport: cannot send geohash PM - not in a location channel and no geohash provided")
                return
            }
            selected.channel.geohash
        }

        val fromIdentity = try {
            geohashIdentityProvider(geohash)
        } catch (e: Exception) {
            Log.e(TAG, "NostrTransport: cannot derive geohash identity for $geohash: ${e.message}")
            return
        }

        transportScope.launch {
            try {
                if (toRecipientHex.isEmpty()) return@launch

                val embedded = NostrEmbeddedBitChat.encodePMForNostrNoRecipient(
                    content = content,
                    messageID = messageID
                ) ?: run {
                    Log.e(TAG, "NostrTransport: failed to embed geohash PM packet")
                    return@launch
                }

                val giftWraps = NostrProtocol.createPrivateMessage(
                    content = embedded,
                    recipientPubkey = toRecipientHex,
                    senderIdentity = fromIdentity,
                    format = NostrProtocol.EnvelopeFormat.LEGACY_V2
                )
                giftWraps.forEach(geohashEventSender)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to send geohash private message: ${e.message}")
            }
        }
    }

    // MARK: - Internals

    private fun CoreEnvelopeFormat.toAndroidEnvelopeFormat(): NostrProtocol.EnvelopeFormat = when (this) {
        CoreEnvelopeFormat.LEGACY_V2 -> NostrProtocol.EnvelopeFormat.LEGACY_V2
        CoreEnvelopeFormat.NIP44_V2 -> NostrProtocol.EnvelopeFormat.NIP44_V2
    }

    /** Monotonic rumor clock backed by `bitchat-core` (`StandardRumorClock`). */
    private val rumorClock = StandardRumorClock(MAX_TRACKED_RUMOR_TIMES.toUInt())

    private fun standardRumorCreatedAt(recipientHex: String, content: String): Int =
        rumorClock.nextCreatedAt(recipientHex, content, nowSeconds().toLong()).toInt()

    private fun sendStandardNip17Plaintext(
        content: String,
        recipientHex: String,
        senderIdentity: NostrIdentity
    ) {
        // MessageRouter refuses these first; nothing is published if one gets here anyway.
        if (!NostrProtocol.fitsStandardNip17Plaintext(content)) {
            Log.w(TAG, "Plain NIP-17 message exceeds ${NostrProtocol.MAX_STANDARD_NIP17_PLAINTEXT_BYTES} bytes; not sent")
            return
        }
        val outgoing = NostrProtocol.createNip17PrivateMessageWithSelfCopy(
            content = content,
            recipientPubkey = recipientHex,
            senderIdentity = senderIdentity,
            rumorCreatedAt = standardRumorCreatedAt(recipientHex, content)
        )
        // Remember the rumor first, so the self-copy the relays echo back to our own inbox is
        // never stored as a second outgoing message.
        peerInteropStore.recordOwnOutgoingRumor(outgoing.rumorId)
        dispatchAccountEvents(listOf(outgoing.toRecipient), recipientHex, lookupRelays = true)
        // Our own inbox is the default relay set our kind-10050 list advertises.
        accountEventSender(outgoing.selfCopy, emptyList())
    }

    private fun dispatchAccountEvents(
        events: List<NostrEvent>,
        recipientHex: String,
        lookupRelays: Boolean
    ) {
        val cachedRelays = peerInteropStore.dmRelays(recipientHex)
        events.forEach { event ->
            accountEventSender(event, cachedRelays)
        }
        if (!lookupRelays) return

        // Refresh the recipient's kind-10050 inbox list even when one is cached (the resolver's
        // cooldown bounds the traffic), and deliver these events to any inbox relay the send
        // above missed. A first message to a peer that reads only its own inbox relays would
        // otherwise never arrive. The default relays already carry the events as a fallback.
        runCatching {
            dmRelayResolverProvider().deliverToMissedInboxRelays(recipientHex, cachedRelays) { missedRelays ->
                events.forEach { event -> accountInboxEventSender(event, missedRelays) }
            }
        }
    }

    /**
     * Resolve Nostr public key for a peer ID
     */
    private fun resolveNostrPublicKey(peerID: String): String? {
        try {
            peerInteropStore.accountDmPubkey(peerID)?.let { return it }

            ContactDirectory.resolve(peerID).nostrPubkey?.let { return it }

            com.bitchat.android.favorites.FavoritesPersistenceService.shared.findNostrPubkeyForPeerID(peerID)?.let { return it }

            if (ContactIdentityResolver.isNoiseKeyHex(peerID)) {
                val noiseKey = ContactIdentityResolver.bytesFromHex(peerID) ?: return null
                val favoriteStatus = com.bitchat.android.favorites.FavoritesPersistenceService.shared.getFavoriteStatus(noiseKey)
                if (favoriteStatus?.peerNostrPublicKey != null) return favoriteStatus.peerNostrPublicKey
            }

            if (ContactIdentityResolver.isMeshPeerId(peerID)) {
                val fallbackStatus = com.bitchat.android.favorites.FavoritesPersistenceService.shared.getFavoriteStatus(peerID)
                return fallbackStatus?.peerNostrPublicKey
            }

            return null
        } catch (e: Exception) {
            Log.e(TAG, "Failed to resolve Nostr public key for $peerID: ${e.message}")
            return null
        }
    }

    /** Clears queued receipts, rumor timestamps, in-flight sends, and pre-panic peer identity during panic wipe. */
    fun clearForPanic() {
        panicGeneration.incrementAndGet()
        transportScope.coroutineContext.cancelChildren()
        readQueue.clear()
        isSendingReadAcks.set(false)
        rumorClock.clear()
        senderPeerID = ""
    }

    fun cleanup() {
        transportScope.cancel()
    }
}
