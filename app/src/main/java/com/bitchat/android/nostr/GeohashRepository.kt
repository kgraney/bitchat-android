package com.bitchat.android.nostr

import android.app.Application
import com.bitchat.android.model.PeerNickname
import com.bitchat.android.ui.ChatState
import com.bitchat.android.ui.GeoPerson
import com.bitchat.core.NamedPeerEntryFfi
import com.bitchat.core.NicknameResolutionFfi
import com.bitchat.core.NicknameSuffixModeFfi
import com.bitchat.core.nicknameDisambiguatedDisplayName
import com.bitchat.core.nicknameDuplicateBaseNames
import com.bitchat.core.nicknameFindGeohashPubkeyForBlock
import com.bitchat.core.nicknameFindPubkeyByShortId
import com.bitchat.core.nicknameIdentitySuffix4
import com.bitchat.core.nicknameResolvePeerId
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Date

/**
 * GeohashRepository
 * - Owns geohash participant tracking and nickname caching
 * - Maintains lightweight state for geohash-related UI
 */
class GeohashRepository(
    private val application: Application,
    private val state: ChatState,
    private val dataManager: com.bitchat.android.services.DataManager,
    private val scope: CoroutineScope,
    private val participantStore: GeohashParticipantStore = GeohashParticipantStore()
) {
    companion object {
        private const val PRESENCE_REFRESH_INTERVAL_MS = 100L
    }

    // Shared-store collectors may resume inline while the store's monitor is held.
    // Scheduling must not acquire the UI projection monitor in that callback.
    private val presenceRefreshLock = Any()
    private var presenceRefreshJob: Job? = null
    private val geohashParticipants get() = participantStore.snapshots.value.participants
    private val geoNicknames get() = participantStore.snapshots.value.nicknames

    /** Refresh UI projections for chat events received by the process-owned repository too. */
    fun observeParticipants(): Job = scope.launch {
        try {
            participantStore.snapshots.collect { schedulePresenceRefresh() }
        } finally {
            synchronized(presenceRefreshLock) {
                presenceRefreshJob?.cancel()
                presenceRefreshJob = null
            }
        }
    }

    // conversation key (e.g., "nostr_<pub16>") -> source geohash it belongs to
    private val conversationGeohash: MutableMap<String, String> = mutableMapOf()

    @Synchronized
    fun setConversationGeohash(convKey: String, geohash: String) {
        if (geohash.isNotEmpty()) {
            conversationGeohash[convKey] = geohash
        }
    }

    @Synchronized
    fun getConversationGeohash(convKey: String): String? = conversationGeohash[convKey]

    /**
     * Resolve a nickname, optionally with its "#abcd" pubkey suffix, to a single pubkey.
     * Returns null when the name is ambiguous so callers never act on the wrong user.
     */
    @Synchronized
    fun findPubkeyByNickname(targetNickname: String): String? {
        val entries = geoNicknames.entries.map { (pubkey, name) ->
            NamedPeerEntryFfi(id = pubkey, nickname = name)
        }
        return (nicknameResolvePeerId(
            query = targetNickname,
            peers = entries,
            mode = NicknameSuffixModeFfi.GEOHASH_SUFFIX4
        ) as? NicknameResolutionFfi.Unique)?.id
    }

    /** Resolve a block command within the displayed channel, including anonymous senders. */
    fun findPubkeyForGeohashBlock(geohash: String, targetNickname: String): String? {
        val snapshot = participantStore.snapshots.value
        val entries = ArrayList<NamedPeerEntryFfi>()
        for (pubkey in snapshot.participants[geohash].orEmpty().keys) {
            if (dataManager.isGeohashUserBlocked(pubkey)) continue
            entries += NamedPeerEntryFfi(id = pubkey, nickname = snapshot.nicknames[pubkey] ?: "anon")
        }
        // A person can age out of presence while their message is still visible.
        for (message in state.getChannelMessagesValue()["geo:$geohash"].orEmpty()) {
            val pubkey = message.senderNostrPubkey?.lowercase() ?: continue
            if (dataManager.isGeohashUserBlocked(pubkey)) continue
            entries += NamedPeerEntryFfi(id = pubkey, nickname = message.originalSender ?: message.sender)
        }
        return (nicknameFindGeohashPubkeyForBlock(targetNickname, entries) as? NicknameResolutionFfi.Unique)?.id
    }

    @Synchronized
    fun findPubkeyByShortId(shortId: String): String? {
        val keys = LinkedHashSet<String>()
        geoNicknames.keys.forEach { keys.add(it.lowercase()) }
        geohashParticipants.values.forEach { participants ->
            participants.keys.forEach { keys.add(it.lowercase()) }
        }
        val entries = keys.map { NamedPeerEntryFfi(id = it, nickname = "") }
        return (nicknameFindPubkeyByShortId(shortId, entries) as? NicknameResolutionFfi.Unique)?.id
    }

    // peerID alias -> nostr pubkey mapping for geohash DMs and temp aliases
    private val nostrKeyMapping: MutableMap<String, String> = mutableMapOf()

    // Current geohash in view.  Written from the UI thread when the user picks
    // a channel and read from Nostr handler and timer threads - including from
    // the @Synchronized methods below, which only see a published write if the
    // write itself is synchronized.  NotificationManager marks its copy of this
    // state @Volatile for the same reason.
    private var currentGeohash: String? = null

    @Synchronized
    fun setCurrentGeohash(geo: String?) { currentGeohash = geo }

    @Synchronized
    fun getCurrentGeohash(): String? = currentGeohash

    @Synchronized
    fun clearAll() {
        synchronized(presenceRefreshLock) {
            presenceRefreshJob?.cancel()
            presenceRefreshJob = null
        }
        participantStore.clear()
        nostrKeyMapping.clear()
        state.setGeohashPeople(emptyList())
        state.setTeleportedGeo(emptySet())
        state.setGeohashParticipantCounts(emptyMap())
        currentGeohash = null
    }

    /** Remembers the name someone gave in a channel. One with nothing to see counts as none. */
    @Synchronized
    fun cacheNickname(pubkeyHex: String, rawNickname: String) {
        val nickname = PeerNickname.clean(rawNickname) ?: return
        val lower = pubkeyHex.lowercase()
        val previous = geoNicknames[lower]
        participantStore.cacheNickname(lower, nickname)
        if (previous != nickname && currentGeohash != null) {
            schedulePresenceRefresh()
        }
    }

    @Synchronized
    fun getCachedNickname(pubkeyHex: String): String? = geoNicknames[pubkeyHex.lowercase()]

    @Synchronized
    fun markTeleported(pubkeyHex: String) {
        participantStore.markTeleported(pubkeyHex)
        state.setTeleportedGeo(participantStore.snapshots.value.teleported)
    }

    @Synchronized
    fun isPersonTeleported(pubkeyHex: String): Boolean {
        return pubkeyHex.lowercase() in participantStore.snapshots.value.teleported
    }

    /** Counts a geohash chat or heartbeat event under the shared activity rule. */
    @Synchronized
    fun recordActivity(geohash: String, event: NostrEvent) {
        participantStore.recordEvent(
            geohash = geohash,
            pubkey = event.pubkey,
            kind = event.kind,
            eventId = event.id,
            createdAtMillis = event.createdAt * 1000L,
            content = event.content
        )
        schedulePresenceRefresh()
    }

    @Synchronized
    fun updateParticipant(geohash: String, participantId: String, lastSeen: Date) {
        participantStore.updateParticipant(geohash, participantId, lastSeen.time)
        schedulePresenceRefresh()
    }

    /** Coalesce relay bursts and shared-store updates into one UI snapshot per interval. */
    private fun schedulePresenceRefresh() {
        synchronized(presenceRefreshLock) {
            if (presenceRefreshJob?.isActive == true) return
            presenceRefreshJob = scope.launch {
                delay(PRESENCE_REFRESH_INTERVAL_MS)
                synchronized(presenceRefreshLock) {
                    presenceRefreshJob = null
                }
                // Release the scheduling lock before taking repository or shared-store locks.
                synchronized(this@GeohashRepository) {
                    refreshGeohashPeople()
                    updateReactiveParticipantCounts()
                }
            }
        }
    }

    @Synchronized
    fun geohashParticipantCount(geohash: String): Int {
        participantStore.pruneExpired()
        val participants = geohashParticipants[geohash] ?: return 0
        // exclude blocked users
        return participants.keys.count { !dataManager.isGeohashUserBlocked(it) }
    }

    @Synchronized
    fun refreshGeohashPeople() {
        state.setTeleportedGeo(participantStore.snapshots.value.teleported)
        val geohash = currentGeohash
        if (geohash == null) {
            state.setGeohashPeople(emptyList())
            return
        }
        participantStore.pruneExpired()
        val participants = geohashParticipants[geohash].orEmpty()
        val myHex = try {
            NostrIdentityBridge.deriveIdentity(geohash, application).publicKeyHex
        } catch (_: Exception) {
            null
        }
        // exclude blocked users from people list
        val people = participants.filterKeys { !dataManager.isGeohashUserBlocked(it) }
            .map { (pubkeyHex, lastSeen) ->
            // Use our actual nickname for self; otherwise use cached nickname or anon
            val base = if (myHex != null && myHex.equals(pubkeyHex, true)) {
                state.getNicknameValue() ?: "anon"
            } else {
                getCachedNickname(pubkeyHex) ?: "anon"
            }
            GeoPerson(
                id = pubkeyHex.lowercase(),
                displayName = base, // UI can add #hash if necessary
                lastSeen = Date(lastSeen)
            )
        }.sortedByDescending { it.lastSeen }
        state.setGeohashPeople(people)
    }

    @Synchronized
    fun updateReactiveParticipantCounts() {
        participantStore.pruneExpired()
        val counts = mutableMapOf<String, Int>()
        for ((gh, participants) in geohashParticipants) {
            counts[gh] = participants.keys.count { !dataManager.isGeohashUserBlocked(it) }
        }
        state.setGeohashParticipantCounts(counts)
    }

    @Synchronized
    fun putNostrKeyMapping(tempKeyOrPeer: String, pubkeyHex: String) {
        nostrKeyMapping[tempKeyOrPeer] = pubkeyHex
    }

    @Synchronized
    fun getNostrKeyMapping(): Map<String, String> = nostrKeyMapping.toMap()

    @Synchronized
    fun displayNameForNostrPubkey(pubkeyHex: String): String {
        val suffix = nicknameIdentitySuffix4(pubkeyHex, NicknameSuffixModeFfi.GEOHASH_SUFFIX4)
        val lower = pubkeyHex.lowercase()
        // Self nickname if matches current identity of current geohash
        val current = currentGeohash
        if (current != null) {
            try {
                val my = NostrIdentityBridge.deriveIdentity(current, application)
                if (my.publicKeyHex.equals(lower, true)) {
                    return "${state.getNicknameValue()}#$suffix"
                }
            } catch (_: Exception) {}
        }
        val nick = geoNicknames[lower] ?: "anon"
        return "$nick#$suffix"
    }

    @Synchronized
    fun displayNameForNostrPubkeyUI(pubkeyHex: String): String {
        val lower = pubkeyHex.lowercase()
        val current = currentGeohash
        val base: String = try {
            if (current != null) {
                val my = NostrIdentityBridge.deriveIdentity(current, application)
                if (my.publicKeyHex.equals(lower, true)) {
                    state.getNicknameValue() ?: "anon"
                } else geoNicknames[lower] ?: "anon"
            } else geoNicknames[lower] ?: "anon"
        } catch (_: Exception) { geoNicknames[lower] ?: "anon" }
        if (current == null) return base
        return disambiguateGeohashDisplayName(
            pubkeyHex = pubkeyHex,
            lowerPubkeyHex = lower,
            base = base,
            geohash = current
        )
    }

    /**
     * Get display name for any geohash (not just current one) for header titles
     */
    @Synchronized
    fun displayNameForGeohashConversation(pubkeyHex: String, sourceGeohash: String): String {
        val lower = pubkeyHex.lowercase()
        val base = geoNicknames[lower] ?: "anon"
        return disambiguateGeohashDisplayName(
            pubkeyHex = pubkeyHex,
            lowerPubkeyHex = lower,
            base = base,
            geohash = sourceGeohash
        )
    }

    private fun disambiguateGeohashDisplayName(
        pubkeyHex: String,
        lowerPubkeyHex: String,
        base: String,
        geohash: String
    ): String = try {
        val participants = geohashParticipants[geohash] ?: emptyMap()
        val names = ArrayList<String>(participants.size + 1)
        var includedTarget = false
        for (k in participants.keys) {
            if (dataManager.isGeohashUserBlocked(k)) continue
            if (k.equals(lowerPubkeyHex, true)) {
                names += base
                includedTarget = true
            } else {
                names += geoNicknames[k.lowercase()] ?: "anon"
            }
        }
        if (!includedTarget) {
            names += base
        }
        val duplicates = nicknameDuplicateBaseNames(names)
        nicknameDisambiguatedDisplayName(
            peerId = pubkeyHex,
            rawNickname = base,
            duplicateBases = duplicates,
            mode = NicknameSuffixModeFfi.GEOHASH_SUFFIX4
        )
    } catch (_: Exception) {
        base
    }
}
