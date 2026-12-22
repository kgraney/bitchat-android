package com.bitchat.android.model

import android.os.Parcelable
import com.bitchat.core.ChatMessagePayload as CoreChatMessagePayload
import com.bitchat.core.WireException
import com.bitchat.core.decodeChatMessage
import com.bitchat.core.encodeChatMessage
import kotlinx.parcelize.Parcelize
import java.util.*

@Parcelize
enum class BitchatMessageType : Parcelable {
    Message,
    Audio,
    Image,
    File
}

/**
 * Delivery status for messages - exact same as iOS version
 */
sealed class DeliveryStatus : Parcelable {
    @Parcelize
    object Sending : DeliveryStatus()

    @Parcelize
    object Sent : DeliveryStatus()

    @Parcelize
    data class Delivered(val to: String, val at: Date) : DeliveryStatus()

    @Parcelize
    data class Read(val by: String, val at: Date) : DeliveryStatus()

    @Parcelize
    data class Failed(val reason: String) : DeliveryStatus()

    @Parcelize
    data class PartiallyDelivered(val reached: Int, val total: Int) : DeliveryStatus()

    fun getDisplayText(): String {
        return when (this) {
            is Sending -> "Sending..."
            is Sent -> "Sent"
            is Delivered -> "Delivered to ${this.to}"
            is Read -> "Read by ${this.by}"
            is Failed -> "Failed: ${this.reason}"
            is PartiallyDelivered -> "Delivered to ${this.reached}/${this.total}"
        }
    }
}

/**
 * The one rule for updating a message's status. Updates arrive out of order from several
 * transports, so a status only moves forward: a failure may end any unconfirmed send, a failed
 * message may recover, and nothing undoes a delivery or read confirmation.
 */
fun DeliveryStatus?.canBecome(next: DeliveryStatus): Boolean = when {
    next is DeliveryStatus.Failed ->
        this !is DeliveryStatus.Delivered && this !is DeliveryStatus.Read
    this is DeliveryStatus.Failed -> true
    else -> next.rank >= rank
}

private val DeliveryStatus?.rank: Int
    get() = when (this) {
        null, is DeliveryStatus.Failed -> 0
        is DeliveryStatus.Sending -> 1
        is DeliveryStatus.PartiallyDelivered -> 2 // Transfer progress, still on its way out
        is DeliveryStatus.Sent -> 3
        is DeliveryStatus.Delivered -> 4
        is DeliveryStatus.Read -> 5
    }

/**
 * BitchatMessage - 100% compatible with iOS version
 */
@Parcelize
data class BitchatMessage(
    val id: String = UUID.randomUUID().toString().uppercase(),
    val sender: String,
    val content: String,
    val type: BitchatMessageType = BitchatMessageType.Message,
    val timestamp: Date,
    val isRelay: Boolean = false,
    val originalSender: String? = null,
    val isPrivate: Boolean = false,
    val recipientNickname: String? = null,
    val senderPeerID: String? = null,
    val mentions: List<String>? = null,
    val channel: String? = null,
    val encryptedContent: ByteArray? = null,
    val isEncrypted: Boolean = false,
    val deliveryStatus: DeliveryStatus? = null,
    val powDifficulty: Int? = null,
    /**
     * Full canonical Nostr public key supplied by the local Nostr bridge.
     *
     * This is local identity metadata, not part of the Bitchat binary wire format. It lets UI
     * surfaces color the sender by the same stable key while [senderPeerID] remains available for
     * mesh IDs and private-chat routing aliases.
     */
    val senderNostrPubkey: String? = null,
    /**
     * The ID other devices know this message by, when the message itself does not show it: the
     * Nostr event ID of an own location-channel message, learned after [id] was assigned, or the
     * private message ID of a photo or voice note sent over the internet, which outlives the
     * reference that [content] holds until the file is downloaded. Local metadata, never sent.
     */
    val wireMessageID: String? = null,
    /** True when this `#mesh` message arrived via a mesh bridge rather than direct radio. */
    val isBridged: Boolean = false,
    /**
     * Untrusted radio-copy hint recomputed from a bridged event's `m` tag. Used only to replace
     * a bridged row once the matching authenticated radio packet arrives; never owns bridge dedup.
     */
    val bridgeRadioMessageIdHint: String? = null
) : Parcelable {

    /**
     * Convert message to binary payload format via shared Rust `bitchat-core`.
     */
    fun toBinaryPayload(): ByteArray? {
        return try {
            encodeChatMessage(
                CoreChatMessagePayload(
                    id = id,
                    sender = sender,
                    content = content,
                    timestampMillis = timestamp.time.toULong(),
                    isRelay = isRelay,
                    isPrivate = isPrivate,
                    originalSender = originalSender,
                    recipientNickname = recipientNickname,
                    senderPeerId = senderPeerID,
                    mentions = mentions,
                    channel = channel,
                    isEncrypted = isEncrypted,
                    encryptedContent = encryptedContent
                )
            )
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        /**
         * Parse message from binary payload via shared Rust `bitchat-core`.
         */
        fun fromBinaryPayload(data: ByteArray): BitchatMessage? {
            return try {
                val decoded = decodeChatMessage(data)
                BitchatMessage(
                    id = decoded.id,
                    sender = decoded.sender,
                    content = decoded.content,
                    type = BitchatMessageType.Message,
                    timestamp = Date(decoded.timestampMillis.toLong()),
                    isRelay = decoded.isRelay,
                    originalSender = decoded.originalSender,
                    isPrivate = decoded.isPrivate,
                    recipientNickname = decoded.recipientNickname,
                    senderPeerID = decoded.senderPeerId,
                    mentions = decoded.mentions,
                    channel = decoded.channel,
                    encryptedContent = decoded.encryptedContent,
                    isEncrypted = decoded.isEncrypted
                )
            } catch (_: WireException) {
                null
            } catch (_: Exception) {
                null
            }
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as BitchatMessage

        if (id != other.id) return false
        if (sender != other.sender) return false
        if (content != other.content) return false
        if (type != other.type) return false
        if (timestamp != other.timestamp) return false
        if (isRelay != other.isRelay) return false
        if (originalSender != other.originalSender) return false
        if (isPrivate != other.isPrivate) return false
        if (recipientNickname != other.recipientNickname) return false
        if (senderPeerID != other.senderPeerID) return false
        if (mentions != other.mentions) return false
        if (channel != other.channel) return false
        if (encryptedContent != null) {
            if (other.encryptedContent == null) return false
            if (!encryptedContent.contentEquals(other.encryptedContent)) return false
        } else if (other.encryptedContent != null) return false
        if (isEncrypted != other.isEncrypted) return false
        if (deliveryStatus != other.deliveryStatus) return false
        if (wireMessageID != other.wireMessageID) return false

        return true
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + sender.hashCode()
        result = 31 * result + content.hashCode()
        result = 31 * result + type.hashCode()
        result = 31 * result + timestamp.hashCode()
        result = 31 * result + isRelay.hashCode()
        result = 31 * result + (originalSender?.hashCode() ?: 0)
        result = 31 * result + isPrivate.hashCode()
        result = 31 * result + (recipientNickname?.hashCode() ?: 0)
        result = 31 * result + (senderPeerID?.hashCode() ?: 0)
        result = 31 * result + (mentions?.hashCode() ?: 0)
        result = 31 * result + (channel?.hashCode() ?: 0)
        result = 31 * result + (encryptedContent?.contentHashCode() ?: 0)
        result = 31 * result + isEncrypted.hashCode()
        result = 31 * result + (deliveryStatus?.hashCode() ?: 0)
        result = 31 * result + (wireMessageID?.hashCode() ?: 0)
        return result
    }
}

