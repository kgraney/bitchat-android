package com.bitchat.android.nostr

import android.util.Log
import com.bitchat.core.EnvelopeFormat as CoreEnvelopeFormat
import com.bitchat.core.PlaceFeedMediaAttachment
import com.bitchat.core.PrivateMessageOptionsFfi
import com.bitchat.core.TimestampRandomizationFfi
import com.bitchat.core.nostrCreateBitchatPrivateMessage
import com.bitchat.core.nostrCreateDmRelayListEvent
import com.bitchat.core.nostrCreateEphemeralGeohashEvent
import com.bitchat.core.nostrCreateGeohashPresenceEvent
import com.bitchat.core.nostrCreateNip17PrivateMessageWithSelfCopy
import com.bitchat.core.nostrCreatePrivateMessageConfigured
import com.bitchat.core.nostrDecryptPrivateMessageWithOptions
import com.bitchat.core.nostrGeodmConversationKey
import com.bitchat.core.nostrIsGiftWrapAddressedTo
import com.bitchat.core.nostrNip17FallbackMessageId
import com.bitchat.core.nostrNormalizeRelayUrl
import com.bitchat.core.nostrParseDmRelayList
import com.bitchat.core.placeFeedEncodeImetaTag
import com.bitchat.core.placeFeedIsValidHexIdentifier
import com.bitchat.core.placeFeedNormalizePubkeyHex
import com.bitchat.core.placeFeedNormalizeReactionContent
import com.bitchat.core.placeFeedParseExpirationSecs
import com.bitchat.core.placeFeedParseMediaAttachments
import com.bitchat.core.placeFeedParseReactionTarget
import com.bitchat.core.placeFeedParseThreadReference
import com.bitchat.core.placeFeedValidatedPowDifficulty
import com.bitchat.core.protocolFitsStandardNip17Plaintext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * NIP-17 / NIP-59 Protocol Implementation for Private Direct Messages & Kind-10050 DM Relay Lists.
 *
 * Supports both:
 * - BitChat legacy `v2:` envelopes (XChaCha20-Poly1305) for backward compatibility with deployed
 *   BitChat iOS/Android clients.
 * - Standard NIP-17 / NIP-44 v2 / NIP-59 envelopes (secp256k1 x-only ECDH, HKDF-SHA256,
 *   padded RFC 8439 ChaCha20 + HMAC-SHA256) for interoperability with standard Nostr clients
 *   (Damus, Amethyst, Primal, 0xchat, etc.) and BitChat NIP-44 v2 peers.
 */
/** Thrown when a requested NIP-13 difficulty could not be mined within the iteration budget. */
class PoWMiningFailedException(val difficulty: Int) :
    IllegalStateException("Proof of work at difficulty $difficulty did not finish")

object NostrProtocol {

    private const val TAG = "NostrProtocol"

    /** Minimum committed NIP-13 leading-zero bit count for verified PoW badges & filters. */
    const val VERIFIED_POW_THRESHOLD_BITS = 8

    /** Maximum NIP-92 `imeta` attachments parsed or attached per Place Feed post. */
    const val MAX_ATTACHMENTS_PER_NOTE = 4

    /** NIP-10 thread reference parsed from or encoded into a kind-1 event's tags. */
    data class ThreadReference(
        val rootEventID: String,
        val replyEventID: String? = null,
        val replyAuthorPubkey: String? = null
    )

    /**
     * NIP-92 `imeta` attachment metadata for a Blossom content-addressed image blob.
     * Strictly requires a validated public HTTPS URL and 64-char hex SHA-256 hash.
     */
    data class MediaAttachment(
        val url: String,
        val mimeType: String,
        val sha256Hex: String,
        val sizeBytes: Int? = null,
        val dimensions: String? = null
    ) {
        val id: String get() = "$sha256Hex|$url"
    }

    /** Parsed NIP-25 kind-7 reaction target. */
    data class ReactionTarget(
        val targetEventID: String,
        val emoji: String
    )
    
    /**
     * Largest plain NIP-17 message body, in UTF-8 bytes, that BitChat sends or accepts. It keeps
     * every NIP-44 v2 layer within its 65,535-byte plaintext limit.
     */
    const val MAX_STANDARD_NIP17_PLAINTEXT_BYTES = 16_384

    fun fitsStandardNip17Plaintext(content: String): Boolean =
        protocolFitsStandardNip17Plaintext(content)

    enum class EnvelopeFormat {
        LEGACY_V2,
        NIP44_V2
    }

    data class DecryptedPrivateMessage(
        val content: String,
        val senderPubkey: String,
        val timestamp: Int,
        val format: EnvelopeFormat,
        val rumorId: String,
        val rumorTags: List<List<String>>,
        val originalMessageId: String? = null,
        val wireModeHint: String? = null
    ) {
        /**
         * For NIP-17 multi-device self-copies (`senderPubkey == localPubkey`),
         * returns the first `p` tag pointing to a remote peer pubkey.
         */
        fun firstPeerRecipientPubkey(excludingLocalPubkey: String): String? {
            val normalizedLocal = excludingLocalPubkey.lowercase()
            for (tag in rumorTags) {
                if (tag.size >= 2 && tag[0] == "p") {
                    val candidate = tag[1].lowercase()
                    if (HEX_64_REGEX.matches(candidate) && candidate != normalizedLocal) {
                        return candidate
                    }
                }
            }
            return null
        }
    }

    /** Largest base64 NIP-44 v2 payload (65,535 plaintext bytes), per the NIP-44 spec. */
    const val MAXIMUM_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES = 87_472

    /**
     * Bound for BitChat legacy `v2:` envelopes, which have no spec maximum. The largest one our
     * sender produces is a group message at `GroupMessageDelivery.MAX_CONTENT_LENGTH` code points
     * of four-byte UTF-8, about 573 KB after the three base64 layers. Kept with headroom so the
     * receiver is never stricter than the sender.
     */
    const val MAXIMUM_LEGACY_ENVELOPE_CIPHERTEXT_BYTES = 640 * 1024

    const val MAX_DM_RELAYS = 8
    private val HEX_64_REGEX = Regex("^[0-9a-f]{64}$")

    /**
     * Canonical geohash-scoped DM conversation key matching iOS `GeoDMConversationKey` via
     * `bitchat-core`: `"nostr_" + hex(SHA256("bitchat-geodm-v1|<geohash>|<pubkey>"))[..16]`.
     */
    fun geoDmConversationKey(pubkeyHex: String, geohash: String): String =
        nostrGeodmConversationKey(pubkeyHex, geohash)

    /**
     * Canonical deterministic fallback message ID for standard NIP-17 messages via `bitchat-core`.
     */
    fun nip17FallbackMessageId(
        senderPubkeyHex: String,
        rumorTimestampSecs: Int,
        content: String
    ): String = nostrNip17FallbackMessageId(senderPubkeyHex, rumorTimestampSecs.toLong(), content)

    /**
     * Create a private message gift-wrap (receiver copy only) via `bitchat-core`.
     * Defaults to [EnvelopeFormat.LEGACY_V2] for backward compatibility with deployed BitChat peers.
     */
    fun createPrivateMessage(
        content: String,
        recipientPubkey: String,
        senderIdentity: NostrIdentity,
        format: EnvelopeFormat = EnvelopeFormat.LEGACY_V2,
        rumorCreatedAt: Int = (System.currentTimeMillis() / 1000).toInt()
    ): List<NostrEvent> {
        val normalizedRecipient = normalizeHexPubkey(recipientPubkey)
        val nowUnixSecs = System.currentTimeMillis() / 1000L
        val event = nostrCreatePrivateMessageConfigured(
            content = content,
            recipientPubkeyHex = normalizedRecipient,
            senderPrivateKeyHex = senderIdentity.privateKeyHex,
            options = PrivateMessageOptionsFfi(
                format = format.toCoreFormat(),
                extraRumorTags = emptyList(),
                wrapRecipientPubkeyHex = null,
                rumorCreatedAt = rumorCreatedAt.toLong(),
                nowUnixSecs = nowUnixSecs,
                timestampRandomization = TimestampRandomizationFfi.Backdate(
                    NostrCrypto.NIP17_DEFAULT_MAX_PAST_SECONDS.toLong()
                ),
                includeLegacyRecipientPTag = true,
                maxLegacyCiphertextBytes = MAXIMUM_LEGACY_ENVELOPE_CIPHERTEXT_BYTES.toUInt()
            )
        ).toAndroidEvent()
        return listOf(event)
    }

    /**
     * Creates a BitChat-embedded (`bitchat1:`) private message in [preferredFormat] via `bitchat-core`,
     * automatically falling back to [EnvelopeFormat.LEGACY_V2] (up to 640 KiB) if [preferredFormat]
     * is [EnvelopeFormat.NIP44_V2] and exceeds NIP-44 v2's 65,535-byte plaintext limit.
     */
    fun createBitchatPrivateMessage(
        content: String,
        recipientPubkey: String,
        senderIdentity: NostrIdentity,
        preferredFormat: EnvelopeFormat
    ): List<NostrEvent> {
        val normalizedRecipient = normalizeHexPubkey(recipientPubkey)
        val nowUnixSecs = System.currentTimeMillis() / 1000L
        val event = nostrCreateBitchatPrivateMessage(
            content = content,
            recipientPubkeyHex = normalizedRecipient,
            senderPrivateKeyHex = senderIdentity.privateKeyHex,
            preferredFormat = preferredFormat.toCoreFormat(),
            rumorCreatedAt = nowUnixSecs,
            nowUnixSecs = nowUnixSecs,
            maxPastSecs = NostrCrypto.NIP17_DEFAULT_MAX_PAST_SECONDS.toLong(),
            maxLegacyCiphertextBytes = MAXIMUM_LEGACY_ENVELOPE_CIPHERTEXT_BYTES.toUInt()
        ).toAndroidEvent()
        return listOf(event)
    }

    /**
     * Create a standard NIP-17 / NIP-44 v2 / NIP-59 private DM gift-wrap (kind 1059) via `bitchat-core`.
     */
    fun createNip17PrivateMessage(
        content: String,
        recipientPubkey: String,
        senderIdentity: NostrIdentity,
        extraRumorTags: List<List<String>> = emptyList(),
        wrapRecipientPubkey: String? = null,
        rumorCreatedAt: Int = (System.currentTimeMillis() / 1000).toInt()
    ): NostrEvent {
        val normalizedRecipient = normalizeHexPubkey(recipientPubkey)
        val normalizedWrapTarget = wrapRecipientPubkey?.let(::normalizeHexPubkey)
        val nowUnixSecs = System.currentTimeMillis() / 1000L
        return nostrCreatePrivateMessageConfigured(
            content = content,
            recipientPubkeyHex = normalizedRecipient,
            senderPrivateKeyHex = senderIdentity.privateKeyHex,
            options = PrivateMessageOptionsFfi(
                format = CoreEnvelopeFormat.NIP44_V2,
                extraRumorTags = extraRumorTags,
                wrapRecipientPubkeyHex = normalizedWrapTarget,
                rumorCreatedAt = rumorCreatedAt.toLong(),
                nowUnixSecs = nowUnixSecs,
                timestampRandomization = TimestampRandomizationFfi.Backdate(
                    NostrCrypto.NIP17_DEFAULT_MAX_PAST_SECONDS.toLong()
                ),
                includeLegacyRecipientPTag = false,
                maxLegacyCiphertextBytes = MAXIMUM_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES.toUInt()
            )
        ).toAndroidEvent()
    }

    /** A standard NIP-17 DM: the recipient's gift wrap and the sender's own copy of the same rumor. */
    data class Nip17Outgoing(
        val rumorId: String,
        val toRecipient: NostrEvent,
        val selfCopy: NostrEvent
    )

    /**
     * Creates a standard NIP-17 DM and a copy of the exact same canonical rumor gift-wrapped to
     * [senderIdentity] via `bitchat-core`, so other clients on this account show it as sent.
     */
    fun createNip17PrivateMessageWithSelfCopy(
        content: String,
        recipientPubkey: String,
        senderIdentity: NostrIdentity,
        rumorCreatedAt: Int = (System.currentTimeMillis() / 1000).toInt()
    ): Nip17Outgoing {
        val normalizedRecipient = normalizeHexPubkey(recipientPubkey)
        val nowUnixSecs = System.currentTimeMillis() / 1000L
        val pair = nostrCreateNip17PrivateMessageWithSelfCopy(
            content = content,
            recipientPubkeyHex = normalizedRecipient,
            senderPrivateKeyHex = senderIdentity.privateKeyHex,
            extraRumorTags = emptyList(),
            rumorCreatedAt = rumorCreatedAt.toLong(),
            nowUnixSecs = nowUnixSecs,
            maxPastSecs = NostrCrypto.NIP17_DEFAULT_MAX_PAST_SECONDS.toLong()
        )
        return Nip17Outgoing(
            rumorId = pair.rumorId,
            toRecipient = pair.toRecipient.toAndroidEvent(),
            selfCopy = pair.selfCopy.toAndroidEvent()
        )
    }

    /**
     * Checks whether the outer tags of [giftWrap] address [recipientPubkeyHex] and no other key,
     * delegated to `bitchat-core` (`nostrIsGiftWrapAddressedTo`).
     */
    fun isGiftWrapAddressed(giftWrap: NostrEvent, recipientPubkeyHex: String): Boolean =
        nostrIsGiftWrapAddressedTo(giftWrap.toCoreEvent(), recipientPubkeyHex)

    /**
     * Decrypt a received private envelope (auto-detecting BitChat legacy `v2:` vs. standard NIP-44 v2)
     * with strict fail-closed NIP-59 / NIP-17 validation via `bitchat-core`.
     */
    fun decryptPrivateMessageDetailed(
        giftWrap: NostrEvent,
        recipientIdentity: NostrIdentity,
        outerSignatureAlreadyVerified: Boolean = false
    ): DecryptedPrivateMessage? {
        return try {
            val decrypted = nostrDecryptPrivateMessageWithOptions(
                giftWrap = giftWrap.toCoreEvent(),
                recipientPrivateKeyHex = recipientIdentity.privateKeyHex,
                maxLegacyCiphertextBytes = MAXIMUM_LEGACY_ENVELOPE_CIPHERTEXT_BYTES.toUInt(),
                verifyOuterSignature = !outerSignatureAlreadyVerified
            )
            DecryptedPrivateMessage(
                content = decrypted.content,
                senderPubkey = decrypted.senderPubkey,
                timestamp = decrypted.timestamp.toInt(),
                format = decrypted.format.toAndroidFormat(),
                rumorId = decrypted.rumorId,
                rumorTags = decrypted.rumorTags,
                originalMessageId = decrypted.originalMessageId,
                wireModeHint = decrypted.wireModeHint
            )
        } catch (e: Exception) {
            Log.w(TAG, "Failed to decrypt private message: ${e.message}")
            null
        }
    }

    /**
     * Decrypt a received NIP-17 / BitChat private message.
     * Returns (content, senderPubkey, timestamp) or null if validation/decryption fails.
     */
    fun decryptPrivateMessage(
        giftWrap: NostrEvent,
        recipientIdentity: NostrIdentity,
        outerSignatureAlreadyVerified: Boolean = false
    ): Triple<String, String, Int>? {
        val detailed = decryptPrivateMessageDetailed(
            giftWrap = giftWrap,
            recipientIdentity = recipientIdentity,
            outerSignatureAlreadyVerified = outerSignatureAlreadyVerified
        ) ?: return null
        return Triple(detailed.content, detailed.senderPubkey, detailed.timestamp)
    }

    /**
     * Validates and normalizes a public-internet `wss://` relay URL.
     *
     * Rejects non-`wss://` schemes, credentials, queries, fragments, localhost, `.local`,
     * `.internal`, `.home.arpa`, `.onion`, private/link-local/reserved IP literals, and
     * malformed URLs via [PublicInternet.httpsUrl].
     */
    fun normalizeRelayUrl(raw: String): String? {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("wss://", ignoreCase = true)) return null
        if ('?' in trimmed || '#' in trimmed) return null
        val normalized = nostrNormalizeRelayUrl(trimmed, null) ?: return null
        if (!normalized.startsWith("wss://")) return null
        val host = normalized.removePrefix("wss://").substringBefore('/').substringBefore(':')
        if (host.endsWith(".onion")) return null
        return normalized
    }

    /**
     * Create a signed NIP-17 kind-10050 DM relay list event via `bitchat-core`.
     * Filters to valid public `wss://` relay URLs, deduplicates, and caps at [MAX_DM_RELAYS].
     */
    fun createDmRelayListEvent(
        relayUrls: List<String>,
        senderIdentity: NostrIdentity,
        createdAt: Int = (System.currentTimeMillis() / 1000).toInt()
    ): NostrEvent {
        // Apply Android's strict public-wss:// filter (rejecting queries, fragments, and .onion)
        // before delegating kind-10050 construction, dedup/cap, and Schnorr signing to bitchat-core.
        val sanitized = relayUrls.mapNotNull(::normalizeRelayUrl)
        return nostrCreateDmRelayListEvent(
            relayUrls = sanitized,
            senderPrivateKeyHex = senderIdentity.privateKeyHex,
            nowUnixSecs = createdAt.toLong()
        ).toAndroidEvent()
    }

    /**
     * Parses valid public `wss://` relay URLs from a verified NIP-17 kind-10050 event via `bitchat-core`.
     * Returns an empty list if kind or signature verification fails.
     */
    fun parseDmRelayList(event: NostrEvent): List<String> =
        nostrParseDmRelayList(event.toCoreEvent()).mapNotNull(::normalizeRelayUrl)

    /**
     * Create a geohash-scoped text note (kind 1) for Place Feed, compatible with iOS
     * `NostrProtocol.createGeohashTextNote`. Supports optional NIP-40 expiration, urgency,
     * teleport marker, NIP-10 thread reply tags, NIP-92 `imeta` attachments, and optional
     * NIP-13 Proof-of-Work mining.
     */
    suspend fun createGeohashTextNote(
        content: String,
        geohash: String,
        senderIdentity: NostrIdentity,
        nickname: String? = null,
        expiresAtSeconds: Long? = null,
        urgent: Boolean = false,
        replyTo: ThreadReference? = null,
        teleported: Boolean = false,
        attachments: List<MediaAttachment> = emptyList(),
        createdAtSeconds: Int = (System.currentTimeMillis() / 1000).toInt(),
        powDifficulty: Int? = null
    ): NostrEvent = withContext(Dispatchers.Default) {
        val tags = mutableListOf<List<String>>()
        tags.add(listOf("g", geohash.lowercase()))

        val trimmedNick = nickname?.trim()
        if (!trimmedNick.isNullOrEmpty()) {
            tags.add(listOf("n", trimmedNick))
        }

        if (expiresAtSeconds != null && expiresAtSeconds > 0L) {
            tags.add(listOf("expiration", expiresAtSeconds.toString()))
        }

        if (urgent) {
            tags.add(listOf("t", "urgent"))
        }

        if (teleported) {
            tags.add(listOf("t", "teleport"))
        }

        if (replyTo != null && isValidHexIdentifier(replyTo.rootEventID)) {
            val rootId = replyTo.rootEventID.lowercase()
            tags.add(listOf("e", rootId, "", "root"))
            val directReply = replyTo.replyEventID?.lowercase()
            if (directReply != null && directReply != rootId && isValidHexIdentifier(directReply)) {
                tags.add(listOf("e", directReply, "", "reply"))
            }
            val authorPubkey = replyTo.replyAuthorPubkey?.lowercase()
            if (authorPubkey != null && isValidHexIdentifier(authorPubkey)) {
                tags.add(listOf("p", authorPubkey))
            }
        }

        for (attachment in attachments.take(MAX_ATTACHMENTS_PER_NOTE)) {
            tags.add(imetaTag(attachment))
        }

        var event = NostrEvent(
            pubkey = senderIdentity.publicKeyHex,
            createdAt = createdAtSeconds,
            kind = NostrKind.TEXT_NOTE,
            tags = tags,
            content = content
        )

        val effectivePow = powDifficulty ?: run {
            val powSettings = PoWPreferenceManager.getCurrentSettings()
            if (powSettings.enabled && powSettings.difficulty > 0) powSettings.difficulty else 0
        }
        if (effectivePow > 0) {
            try {
                PoWPreferenceManager.startMining()
                // Expected work is 2^difficulty hashes; allow ~5x that so a requested difficulty
                // almost never runs out of iterations.
                val budget = if (effectivePow >= 30) Int.MAX_VALUE
                else maxOf(2_000_000L, (1L shl effectivePow) * 5L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                // Fail closed: never silently publish an unmined note when PoW was requested.
                event = NostrProofOfWork.mineEvent(
                    event = event,
                    targetDifficulty = effectivePow,
                    maxIterations = budget
                ) ?: throw PoWMiningFailedException(effectivePow)
            } finally {
                PoWPreferenceManager.stopMining()
            }
        }

        return@withContext senderIdentity.signEvent(event)
    }

    /**
     * Create a NIP-25 reaction (kind 7) targeting a Place Feed post or reply.
     * Carries the place's `g` tag so the single per-place subscription receives both posts
     * and reactions without extra Tor sockets. Matches iOS `createGeohashReactionEvent`.
     */
    suspend fun createGeohashReactionEvent(
        emoji: String,
        targetEventID: String,
        targetAuthorPubkey: String?,
        geohash: String,
        senderIdentity: NostrIdentity,
        createdAtSeconds: Int = (System.currentTimeMillis() / 1000).toInt()
    ): NostrEvent = withContext(Dispatchers.Default) {
        val normalizedEmoji = normalizeReactionContent(emoji) ?: "❤️"
        val tags = mutableListOf(
            listOf("g", geohash.lowercase()),
            listOf("e", targetEventID.trim().lowercase())
        )
        val author = targetAuthorPubkey?.trim()?.lowercase()
        if (author != null && isValidHexIdentifier(author)) {
            tags.add(listOf("p", author))
        }
        val event = NostrEvent(
            pubkey = senderIdentity.publicKeyHex,
            createdAt = createdAtSeconds,
            kind = NostrKind.REACTION,
            tags = tags,
            content = normalizedEmoji
        )
        return@withContext senderIdentity.signEvent(event)
    }

    /**
     * Create a NIP-09 deletion request (kind 5) for one of our own events.
     * Matches iOS `createDeleteEvent`.
     */
    suspend fun createDeleteEvent(
        eventID: String,
        senderIdentity: NostrIdentity,
        geohash: String? = null,
        createdAtSeconds: Int = (System.currentTimeMillis() / 1000).toInt()
    ): NostrEvent = withContext(Dispatchers.Default) {
        val tags = mutableListOf(listOf("e", eventID.trim().lowercase()))
        val normGeohash = geohash?.trim()?.lowercase()
        if (!normGeohash.isNullOrEmpty()) {
            tags.add(listOf("g", normGeohash))
        }
        val event = NostrEvent(
            pubkey = senderIdentity.publicKeyHex,
            createdAt = createdAtSeconds,
            kind = NostrKind.DELETION,
            tags = tags,
            content = ""
        )
        return@withContext senderIdentity.signEvent(event)
    }

    /**
     * Passive read-only NIP-13 PoW validator delegated to `bitchat-core`.
     * Returns the committed target difficulty if `["nonce", <nonce>, <target>]` is valid
     * (`1..256`) and the event ID meets at least that many leading zero bits; else 0.
     */
    fun validatedPoWDifficulty(idHex: String, tags: List<List<String>>): Int =
        placeFeedValidatedPowDifficulty(idHex, tags).toInt()

    /**
     * Parse a NIP-10 thread reference from a kind-1 note's tags via `bitchat-core`.
     */
    fun parseThreadReference(tags: List<List<String>>): ThreadReference? =
        placeFeedParseThreadReference(tags)?.let {
            ThreadReference(
                rootEventID = it.rootEventId,
                replyEventID = it.replyEventId,
                replyAuthorPubkey = it.replyAuthorPubkey
            )
        }

    /**
     * Parse a NIP-40 `expiration` tag value (Unix seconds) via `bitchat-core`.
     */
    fun parseExpirationEpochSeconds(rawValue: String): Long? =
        placeFeedParseExpirationSecs(rawValue)

    /**
     * Parse a NIP-25 kind-7 reaction event into its target event ID and normalized display
     * emoji via `bitchat-core`.
     */
    fun parseReactionTarget(event: NostrEvent): ReactionTarget? =
        placeFeedParseReactionTarget(event.toCoreEvent())?.let {
            ReactionTarget(targetEventID = it.targetEventId, emoji = it.emoji)
        }

    /**
     * Normalize NIP-25 reaction content via `bitchat-core`.
     */
    fun normalizeReactionContent(raw: String): String? =
        placeFeedNormalizeReactionContent(raw)

    /** Encode a [MediaAttachment] as a NIP-92 `imeta` tag via `bitchat-core`. */
    fun imetaTag(attachment: MediaAttachment): List<String> =
        placeFeedEncodeImetaTag(
            PlaceFeedMediaAttachment(
                url = attachment.url,
                mimeType = attachment.mimeType,
                sha256Hex = attachment.sha256Hex,
                sizeBytes = attachment.sizeBytes?.takeIf { it > 0 }?.toUInt(),
                dimensions = attachment.dimensions
            )
        )

    /**
     * Parse up to [MAX_ATTACHMENTS_PER_NOTE] validated NIP-92 `imeta` tags via `bitchat-core`.
     */
    fun parseMediaAttachments(tags: List<List<String>>): List<MediaAttachment> =
        placeFeedParseMediaAttachments(tags).map {
            MediaAttachment(
                url = it.url,
                mimeType = it.mimeType,
                sha256Hex = it.sha256Hex,
                sizeBytes = it.sizeBytes?.toInt(),
                dimensions = it.dimensions
            )
        }

    /**
     * Decode either a 64-character hex pubkey or an `npub1...` Bech32 string
     * into canonical lowercase 64-char hex via `bitchat-core`.
     */
    fun normalizePubkeyHex(raw: String): String? =
        placeFeedNormalizePubkeyHex(raw)

    internal fun isValidHexIdentifier(value: String): Boolean =
        placeFeedIsValidHexIdentifier(value)

    /**
     * Create a geohash-scoped presence event (kind 20001) via `bitchat-core`.
     * Has no content and no nickname, used for participant counting.
     */
    suspend fun createGeohashPresenceEvent(
        geohash: String,
        senderIdentity: NostrIdentity
    ): NostrEvent = withContext(Dispatchers.Default) {
        nostrCreateGeohashPresenceEvent(
            geohash = geohash,
            senderPrivateKeyHex = senderIdentity.privateKeyHex,
            nowUnixSecs = System.currentTimeMillis() / 1000L
        ).toAndroidEvent()
    }

    /**
     * Create a geohash-scoped ephemeral public message (kind 20000).
     * Delegates directly to `bitchat-core` when PoW is disabled; mines NIP-13 PoW when enabled.
     */
    suspend fun createEphemeralGeohashEvent(
        content: String,
        geohash: String,
        senderIdentity: NostrIdentity,
        nickname: String? = null,
        teleported: Boolean = false
    ): NostrEvent = withContext(Dispatchers.Default) {
        val powSettings = PoWPreferenceManager.getCurrentSettings()
        if (!powSettings.enabled || powSettings.difficulty <= 0) {
            return@withContext nostrCreateEphemeralGeohashEvent(
                content = content,
                geohash = geohash,
                senderPrivateKeyHex = senderIdentity.privateKeyHex,
                nickname = nickname?.takeIf { it.isNotEmpty() },
                teleported = teleported,
                nowUnixSecs = System.currentTimeMillis() / 1000L
            ).toAndroidEvent()
        }

        val tags = mutableListOf<List<String>>()
        tags.add(listOf("g", geohash))

        if (!nickname.isNullOrEmpty()) {
            tags.add(listOf("n", nickname))
        }

        if (teleported) {
            // Use tag consistent with event handlers ("t","teleport")
            tags.add(listOf("t", "teleport"))
        }

        var event = NostrEvent(
            pubkey = senderIdentity.publicKeyHex,
            createdAt = (System.currentTimeMillis() / 1000).toInt(),
            kind = NostrKind.EPHEMERAL_EVENT,
            tags = tags,
            content = content
        )

        Log.d(TAG, "PoW enabled for geohash event: difficulty=${powSettings.difficulty}")
        try {
            PoWPreferenceManager.startMining()

            val minedEvent = NostrProofOfWork.mineEvent(
                event = event,
                targetDifficulty = powSettings.difficulty,
                maxIterations = 2_000_000
            )

            if (minedEvent != null) {
                event = minedEvent
                val actualDifficulty = NostrProofOfWork.calculateDifficulty(event.id)
                Log.d(TAG, "PoW mining successful: target=${powSettings.difficulty}, actual=$actualDifficulty, nonce=${NostrProofOfWork.getNonce(event)}")
            } else {
                Log.w(TAG, "PoW mining failed, proceeding without PoW")
            }
        } finally {
            PoWPreferenceManager.stopMining()
        }

        return@withContext senderIdentity.signEvent(event)
    }

    /**
     * Create an iOS-compatible public `#mesh` rendezvous event (kind 20000) tagged with `r`
     * (precision-6 cell), optional `n` (nickname), and optional `m` (`[stableId, meshSenderId,
     * timestampMs]`) for radio/bridge duplicate reconciliation.
     */
    fun createBridgeMeshEvent(
        content: String,
        cell: String,
        senderIdentity: NostrIdentity,
        nickname: String? = null,
        meshSenderId: String? = null,
        meshTimestampMs: Long? = null,
        createdAtSeconds: Int = (System.currentTimeMillis() / 1000L).toInt()
    ): NostrEvent {
        val tags = mutableListOf(listOf("r", cell))
        nickname?.trim()?.takeIf { it.isNotEmpty() }?.let { tags += listOf("n", it) }
        val sender = meshSenderId?.trim()?.takeIf { it.isNotEmpty() }
        if (sender != null && meshTimestampMs != null) {
            val stableId = com.bitchat.android.model.MeshMessageIdentity.stableID(
                sender,
                meshTimestampMs,
                content
            )
            tags += listOf("m", stableId, sender, meshTimestampMs.toString())
        }
        val event = NostrEvent(
            pubkey = senderIdentity.publicKeyHex,
            createdAt = createdAtSeconds,
            kind = NostrKind.EPHEMERAL_EVENT,
            tags = tags,
            content = content
        )
        return senderIdentity.signEvent(event)
    }

    /** Create an iOS-compatible mesh-bridge presence heartbeat (kind 20001) tagged with `r`. */
    fun createBridgePresenceEvent(
        cell: String,
        senderIdentity: NostrIdentity,
        createdAtSeconds: Int = (System.currentTimeMillis() / 1000L).toInt()
    ): NostrEvent {
        val event = NostrEvent(
            pubkey = senderIdentity.publicKeyHex,
            createdAt = createdAtSeconds,
            kind = NostrKind.GEOHASH_PRESENCE,
            tags = listOf(listOf("r", cell)),
            content = ""
        )
        return senderIdentity.signEvent(event)
    }
    
    // MARK: - Private Methods

    private fun EnvelopeFormat.toCoreFormat(): CoreEnvelopeFormat = when (this) {
        EnvelopeFormat.LEGACY_V2 -> CoreEnvelopeFormat.LEGACY_V2
        EnvelopeFormat.NIP44_V2 -> CoreEnvelopeFormat.NIP44_V2
    }

    private fun CoreEnvelopeFormat.toAndroidFormat(): EnvelopeFormat = when (this) {
        CoreEnvelopeFormat.LEGACY_V2 -> EnvelopeFormat.LEGACY_V2
        CoreEnvelopeFormat.NIP44_V2 -> EnvelopeFormat.NIP44_V2
    }

    private fun normalizeHexPubkey(pubkeyHex: String): String {
        val normalized = pubkeyHex.trim().lowercase()
        require(HEX_64_REGEX.matches(normalized) && NostrCrypto.isValidPublicKey(normalized)) {
            "Invalid 32-byte hex Nostr public key"
        }
        return normalized
    }
}
