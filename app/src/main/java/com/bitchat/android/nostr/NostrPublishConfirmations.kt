package com.bitchat.android.nostr

import com.bitchat.core.PublishConfirmationTracker

/**
 * Waits for relays to answer published events with a NIP-01 `OK`, backed by shared Rust
 * `bitchat-core`'s [PublishConfirmationTracker].
 *
 * Each event is reported exactly once: true as soon as one relay accepts it, false when every
 * relay it went to has refused it, gone away or stayed silent for too long.
 */
internal class NostrPublishConfirmations {
    private val lock = Any()
    private val tracker = PublishConfirmationTracker()
    private val callbacks = HashMap<ULong, (Boolean) -> Unit>()

    fun expect(eventID: String, relayUrls: Set<String>, onResult: (Boolean) -> Unit) {
        synchronized(lock) {
            val result = tracker.expect(
                eventId = eventID,
                connectedRelays = relayUrls.toList(),
                connectingRelays = emptyList()
            ) ?: return
            result.supersededToken?.let { callbacks.remove(it) }
            callbacks[result.token] = onResult
        }
    }

    fun onAnswer(eventID: String, relayUrl: String, accepted: Boolean) {
        val callback = synchronized(lock) {
            val resolved = tracker.onAnswer(
                eventId = eventID,
                relayKey = relayUrl,
                accepted = accepted,
                socketConnected = true
            ) ?: return
            callbacks.remove(resolved.token)
        }
        callback?.invoke(accepted)
    }

    fun onRelayGone(relayUrl: String) {
        val resolved = synchronized(lock) {
            tracker.onRelayGone(relayUrl).mapNotNull { entry ->
                callbacks.remove(entry.token)?.let { it to entry.accepted }
            }
        }
        resolved.forEach { (callback, accepted) -> callback(accepted) }
    }

    fun onTimeout(eventID: String) {
        val callback = synchronized(lock) {
            val timedOut = tracker.onTimeout(eventId = eventID, expectedToken = null) ?: return
            callbacks.remove(timedOut.token)
        }
        callback?.invoke(false)
    }

    fun failAll() {
        val abandoned = synchronized(lock) {
            tracker.failAll().mapNotNull { entry -> callbacks.remove(entry.token) }
        }
        abandoned.forEach { it(false) }
    }
}
