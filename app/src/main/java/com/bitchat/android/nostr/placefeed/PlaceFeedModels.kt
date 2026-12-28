package com.bitchat.android.nostr.placefeed

import com.bitchat.android.nostr.NostrProtocol
import com.bitchat.core.placeFeedSanitizeNickname

/**
 * Sort order for the Place Feed timeline. Matches iOS `PlaceFeedSort`.
 */
enum class PlaceFeedSort(val storageKey: String) {
    LATEST("latest"),
    TOP("top");

    companion object {
        fun fromStorageKey(raw: String?): PlaceFeedSort =
            entries.firstOrNull { it.storageKey == raw } ?: LATEST
    }
}

/**
 * Signal filter for the Place Feed timeline. Matches iOS `PlaceFeedFilter`.
 */
enum class PlaceFeedFilter(val storageKey: String) {
    ALL("all"),
    LOCAL_ONLY("local_only"),
    VERIFIED_POW("verified_pow"),
    TRUSTED("trusted");

    companion object {
        fun fromStorageKey(raw: String?): PlaceFeedFilter =
            entries.firstOrNull { it.storageKey == raw } ?: ALL
    }
}

/**
 * Cryptographic identity posture used when publishing a post or reply.
 * Matches iOS `PostingIdentityMode`.
 */
enum class PostingIdentityMode(val storageKey: String) {
    /** Default: deterministic, unlinkable per-geohash key derived from device seed. */
    PLACE_PERSONA("place_persona"),

    /** Opt-in: persistent primary Nostr identity mirrored to default relays. */
    PUBLIC_IDENTITY("public_identity");

    companion object {
        fun fromStorageKey(raw: String?): PostingIdentityMode =
            entries.firstOrNull { it.storageKey == raw } ?: PLACE_PERSONA
    }
}

/**
 * Lifetime options for Place Feed posts using NIP-40 `expiration` tags.
 * Matches iOS `PostExpiry`.
 */
enum class PostExpiry(
    val storageKey: String,
    val durationSeconds: Long?
) {
    HOURS_1("1h", 1L * 60 * 60),
    HOURS_6("6h", 6L * 60 * 60),
    HOURS_24("24h", 24L * 60 * 60),
    DAYS_7("7d", 7L * 24 * 60 * 60),
    PERMANENT("permanent", null);

    val isPermanent: Boolean get() = this == PERMANENT

    fun expirationEpochSeconds(nowSeconds: Long = System.currentTimeMillis() / 1000L): Long? =
        durationSeconds?.let { nowSeconds + it }

    companion object {
        fun fromStorageKey(raw: String?): PostExpiry =
            entries.firstOrNull { it.storageKey == raw } ?: PERMANENT
    }
}

/**
 * Trust badge state for a Place Feed author based on local contacts & verified fingerprints.
 */
enum class PlaceFeedAuthorTrust {
    NONE,
    FAVORITE,
    VERIFIED;

    val isTrusted: Boolean get() = this != NONE
}

/**
 * Lifecycle state of the Place Feed subscription. Matches iOS `LocationNotesManager.State`.
 */
enum class PlaceFeedState {
    IDLE,
    LOADING,
    CONNECTING,
    READY,
    NO_RELAYS
}

/** What went wrong last. The screen has the words for it. */
enum class PlaceFeedError {
    NO_RELAYS,
    NOT_POSTED,
    POW_TIMED_OUT,
    REACTION_FAILED,
    NOT_DELETED
}

/**
 * Active Place Feed scope describing which geohash is currently displayed.
 */
data class PlaceFeedTarget(
    val geohash: String,
    val locationName: String? = null,
    val isLiveDerived: Boolean = false,
    val isTeleported: Boolean = false
)

/**
 * Aggregated NIP-25 emoji reaction pill for a post or reply.
 */
data class PlaceFeedReaction(
    val emoji: String,
    val count: Int,
    val includesCurrentUser: Boolean
)

/**
 * A kind-1 Place Feed top-level post or NIP-10 reply.
 * Mirrors iOS `LocationNotesManager.Note`.
 */
data class PlaceFeedPost(
    val id: String,
    val pubkey: String,
    val content: String,
    val createdAtSeconds: Long,
    val nickname: String?,
    val geohash: String,
    val expiresAtSeconds: Long? = null,
    val isUrgent: Boolean = false,
    val rootEventId: String? = null,
    val replyToEventId: String? = null,
    val powDifficulty: Int = 0,
    val isTeleported: Boolean = false,
    val attachments: List<NostrProtocol.MediaAttachment> = emptyList()
) {
    val authorSuffix: String get() = pubkey.takeLast(4).lowercase()

    val shortAuthorName: String
        get() = nickname?.trim()?.takeIf { it.isNotEmpty() } ?: "anon"

    val displayName: String get() = "$shortAuthorName#$authorSuffix"

    val hasVerifiedPoW: Boolean
        get() = powDifficulty >= NostrProtocol.VERIFIED_POW_THRESHOLD_BITS

    val isReply: Boolean get() = rootEventId != null
}

/**
 * Shared validation & sanitization helpers for Place Feed geohashes and author metadata.
 */
object PlaceFeedValidation {
    const val MAX_CONTENT_CHARS = 16_000
    const val MAX_COMPOSER_BYTES = 512

    /** Matches iOS `Geohash.isValidGeohash` (1..12 valid base32 chars). */
    fun isValidGeohash(raw: String): Boolean =
        com.bitchat.android.geohash.Geohash.canonicalize(raw) != null

    /** Strips control chars/newlines and caps nickname to 32 UTF-8 bytes via `bitchat-core`. */
    fun sanitizeNickname(raw: String?): String? =
        raw?.let { placeFeedSanitizeNickname(it) }
}
