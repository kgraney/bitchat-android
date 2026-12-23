package com.bitchat.android.nostr

import com.bitchat.android.util.toHexString as utilToHexString
import com.bitchat.core.NostrEvent as CoreNostrEvent
import com.bitchat.core.NostrException
import com.bitchat.core.nostrComputeEventId
import com.bitchat.core.nostrEventFromJson
import com.bitchat.core.nostrEventToJson
import com.bitchat.core.nostrSignEvent
import com.bitchat.core.nostrVerifyEventSignature
import com.google.gson.annotations.SerializedName

/**
 * Nostr Event structure following NIP-01
 * Compatible with iOS implementation
 */
data class NostrEvent(
    var id: String = "",
    val pubkey: String,
    @SerializedName("created_at") val createdAt: Int,
    val kind: Int,
    val tags: List<List<String>>,
    val content: String,
    var sig: String? = null
) {
    
    companion object {
        /**
         * Create from JSON dictionary
         */
        fun fromJson(json: Map<String, Any>): NostrEvent? {
            return try {
                NostrEvent(
                    id = json["id"] as? String ?: "",
                    pubkey = json["pubkey"] as? String ?: return null,
                    createdAt = (json["created_at"] as? Number)?.toLong()?.let(Math::toIntExact) ?: return null,
                    kind = (json["kind"] as? Number)?.toInt() ?: return null,
                    tags = (json["tags"] as? List<List<String>>) ?: return null,
                    content = json["content"] as? String ?: return null,
                    sig = json["sig"] as? String?
                )
            } catch (e: Exception) {
                null
            }
        }
        
        /**
         * Create from JSON string via `bitchat-core` (strict bounded NIP-01 parser).
         */
        fun fromJsonString(jsonString: String): NostrEvent? = try {
            nostrEventFromJson(jsonString).toAndroidEvent()
        } catch (_: Exception) {
            null
        }
        
        /**
         * Create a new text note event
         */
        fun createTextNote(
            content: String,
            publicKeyHex: String,
            privateKeyHex: String,
            tags: List<List<String>> = emptyList(),
            createdAt: Int = (System.currentTimeMillis() / 1000).toInt()
        ): NostrEvent {
            val event = NostrEvent(
                pubkey = publicKeyHex,
                createdAt = createdAt,
                kind = NostrKind.TEXT_NOTE,
                tags = tags,
                content = content
            )
            return event.sign(privateKeyHex)
        }
        
        /**
         * Create a new metadata event (kind 0)
         */
        fun createMetadata(
            metadata: String,
            publicKeyHex: String,
            privateKeyHex: String,
            createdAt: Int = (System.currentTimeMillis() / 1000).toInt()
        ): NostrEvent {
            val event = NostrEvent(
                pubkey = publicKeyHex,
                createdAt = createdAt,
                kind = NostrKind.METADATA,
                tags = emptyList(),
                content = metadata
            )
            return event.sign(privateKeyHex)
        }
    }
    
    internal fun toCoreEvent(): CoreNostrEvent = CoreNostrEvent(
        id = id,
        pubkey = pubkey,
        createdAt = createdAt.toLong(),
        kind = kind.toUInt(),
        tags = tags,
        content = content,
        sig = sig
    )

    /**
     * Sign event with secp256k1 private key via `bitchat-core` (BIP-340 Schnorr).
     * Returns signed event with id and signature set.
     */
    fun sign(privateKeyHex: String): NostrEvent {
        return try {
            val signed = nostrSignEvent(toCoreEvent(), privateKeyHex)
            this.copy(
                id = signed.id,
                sig = signed.sig
            )
        } catch (e: NostrException) {
            throw RuntimeException("Failed to sign event: ${e.message}", e)
        }
    }

    /**
     * Compute event ID (NIP-01) without signing via `bitchat-core`.
     */
    fun computeEventIdHex(): String = nostrComputeEventId(toCoreEvent())

    /**
     * Convert to canonical JSON string via `bitchat-core`.
     */
    fun toJsonString(): String = nostrEventToJson(toCoreEvent())

    /**
     * Validate event signature using BIP-340 Schnorr verification via `bitchat-core`.
     */
    fun isValidSignature(): Boolean {
        if (kind < 0 || sig == null || id.isEmpty() || pubkey.isEmpty()) return false
        return nostrVerifyEventSignature(toCoreEvent())
    }
    
    /**
     * Validate event structure and signature
     */
    fun isValid(): Boolean {
        return try {
            // Basic field validation
            if (pubkey.isEmpty() || content.isEmpty()) return false
            if (createdAt <= 0 || kind < 0) return false
            if (!NostrCrypto.isValidPublicKey(pubkey)) return false
            
            // Signature validation
            isValidSignature()
        } catch (e: Exception) {
            false
        }
    }
}

/**
 * Throws [ArithmeticException] when `created_at` does not fit in [NostrEvent.createdAt]. The event ID
 * covers the timestamp, so truncating it would turn a validly signed event into a forged one, and
 * the relay that delivered it would be quarantined for the forgery.
 */
internal fun com.bitchat.core.NostrEvent.toAndroidEvent(): NostrEvent = NostrEvent(
    id = id,
    pubkey = pubkey,
    createdAt = Math.toIntExact(createdAt),
    kind = kind.toInt(),
    tags = tags,
    content = content,
    sig = sig
)

/**
 * Nostr event kinds
 */
object NostrKind {
    const val METADATA = 0
    const val TEXT_NOTE = 1
    const val DELETION = 5           // NIP-09 event deletion request
    const val REACTION = 7           // NIP-25 emoji reaction
    const val DIRECT_MESSAGE = 14     // NIP-17 direct message (unsigned)
    const val FILE_MESSAGE = 15       // NIP-17 file message (unsigned)
    const val SEAL = 13              // NIP-17 sealed event
    const val GIFT_WRAP = 1059       // NIP-17 gift wrap
    const val DM_RELAY_LIST = 10050  // NIP-17 user's preferred DM relay list
    const val EPHEMERAL_EVENT = 20000 // For geohash channels
    const val GEOHASH_PRESENCE = 20001 // For geohash presence heartbeat
    const val BLOSSOM_AUTH = 24242    // Blossom upload authorization (BUD-02), never sent to relays
}

private fun nostrHexNibble(c: Char): Int {
    val value = com.bitchat.android.util.hexNibbleOrNegative(c)
    if (value < 0) throw NumberFormatException("Invalid hex char: $c")
    return value
}

/**
 * Extension functions for hex encoding/decoding
 */
fun String.hexToByteArray(): ByteArray {
    check(length % 2 == 0) { "Must have an even length" }
    val out = ByteArray(length ushr 1)
    var i = 0
    var pos = 0
    while (pos < length) {
        out[i++] = ((nostrHexNibble(this[pos]) shl 4) or nostrHexNibble(this[pos + 1])).toByte()
        pos += 2
    }
    return out
}

fun ByteArray.toHexString(): String = utilToHexString()
