package com.bitchat.android.nostr

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import com.bitchat.core.nostrBuildDmRelayListUpdate
import com.bitchat.core.nostrDmRelayListDigest

/**
 * Publishes this account's NIP-17 DM relay list (kind 10050).
 *
 * Mirrors iOS `DMRelayListPublisher`:
 * - Computes a SHA-256 digest of `"<pubkeyHex>|<relays>"`.
 * - Suppresses publishing when [allowPublish] returns `false` (Stealth Mode hook for PRV-1),
 *   when [relays] is empty, or when the digest matches the last relay-accepted digest (or is
 *   already in-flight).
 * - Persists the digest ONLY after at least one relay confirms acceptance via NIP-01 `OK`
 *   AND [isStillCurrent] still returns `true` (preventing stale writes across panic wipes).
 */
class DmRelayListPublisher internal constructor(
    private val prefs: SharedPreferences
) {
    companion object {
        private const val PREFS_NAME = "bitchat_dm_relay_list_publisher"
        internal const val DIGEST_KEY = "dm_relay_list_digest"

        @Volatile
        private var INSTANCE: DmRelayListPublisher? = null

        fun getInstance(context: Context): DmRelayListPublisher {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: DmRelayListPublisher(
                    context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                ).also { INSTANCE = it }
            }
        }

        internal fun computeDigest(pubkeyHex: String, normalizedRelays: List<String>): String =
            nostrDmRelayListDigest(pubkeyHex, normalizedRelays)

        /**
         * Builds the kind-10050 event and its digest via `bitchat-core`, or returns `null` if
         * publishing is disallowed, no valid public `wss://` relays exist, or [lastDigest] already
         * matches.
         */
        fun buildUpdate(
            identity: NostrIdentity,
            relays: List<String>,
            allowPublish: Boolean,
            lastDigest: String?
        ): Pair<NostrEvent, String>? {
            val update = runCatching {
                nostrBuildDmRelayListUpdate(
                    senderPrivateKeyHex = identity.privateKeyHex,
                    relays = relays,
                    allowPublish = allowPublish,
                    lastDigest = lastDigest,
                    nowUnixSecs = System.currentTimeMillis() / 1000L
                )
            }.getOrNull() ?: return null
            val coreEvent = update.event
            val event = NostrEvent(
                id = coreEvent.id,
                pubkey = coreEvent.pubkey,
                createdAt = coreEvent.createdAt.toInt(),
                kind = coreEvent.kind.toInt(),
                tags = coreEvent.tags,
                content = coreEvent.content,
                sig = coreEvent.sig
            )
            return event to update.digest
        }
    }

    private val lock = Any()
    private var digestInFlight: String? = null

    fun publishIfChanged(
        identity: NostrIdentity,
        relays: List<String>,
        allowPublish: () -> Boolean = { true },
        send: (NostrEvent, (Boolean) -> Unit) -> Unit,
        isStillCurrent: () -> Boolean,
        /** Called once per attempt actually sent, with whether a relay confirmed it. */
        onAttemptFinished: (accepted: Boolean) -> Unit = {}
    ) {
        val update = synchronized(lock) {
            val lastDigest = prefs.getString(DIGEST_KEY, null)
            val candidate = buildUpdate(
                identity = identity,
                relays = relays,
                allowPublish = allowPublish(),
                lastDigest = lastDigest
            ) ?: return
            if (candidate.second == digestInFlight) return
            digestInFlight = candidate.second
            candidate
        }

        val (event, digest) = update
        send(event) { accepted ->
            synchronized(lock) {
                if (digestInFlight == digest) {
                    digestInFlight = null
                }
                if (accepted && allowPublish() && isStillCurrent()) {
                    prefs.edit { putString(DIGEST_KEY, digest) }
                }
            }
            onAttemptFinished(accepted)
        }
    }

    /** Clears persisted digest and in-flight state (called during panic wipe). */
    fun clear() {
        synchronized(lock) {
            digestInFlight = null
            prefs.edit { clear() }
        }
    }
}
