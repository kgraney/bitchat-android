package com.bitchat.android.nostr

import android.content.Context
import com.bitchat.android.services.ConversationListPreferences
import com.bitchat.android.services.ConversationRepository

/**
 * Moves location chats from the key that earlier versions gave them, which was only a prefix of
 * the pubkey, to the key that also covers the area. Without this a reply opens a second chat.
 *
 * The old registry entries stay, because messages that wait in the outbox still use them. Once a
 * chat has moved there is nothing under its old key, so repeating this does nothing.
 */
internal object GeohashConversationMigration {
    data class Move(
        val oldKey: String,
        val newKey: String,
        val pubkeyHex: String,
        val geohash: String
    )

    fun run(context: Context) {
        val moves = plan(
            geohashByKey = GeohashConversationRegistry.snapshot(),
            pubkeyOf = GeohashAliasRegistry::get,
            isAccountChat = { NostrPeerInteropStore.shared.accountDmPubkey(it) != null }
        )
        if (moves.isEmpty()) return
        val repository = ConversationRepository.getInstance(context)
        val preferences = ConversationListPreferences.getInstance(context)
        moves.forEach { move ->
            GeohashAliasRegistry.put(move.newKey, move.pubkeyHex)
            GeohashConversationRegistry.set(move.newKey, move.geohash)
            preferences.moveConversation(move.oldKey, move.newKey)
            repository.moveConversation(move.oldKey, move.newKey)
        }
    }

    fun plan(
        geohashByKey: Map<String, String>,
        pubkeyOf: (String) -> String?,
        isAccountChat: (String) -> Boolean
    ): List<Move> = geohashByKey.mapNotNull { (key, geohash) ->
        val pubkey = pubkeyOf(key)?.takeIf { it.length == 64 } ?: return@mapNotNull null
        if (!key.equals("nostr_${pubkey.take(16)}", ignoreCase = true)) return@mapNotNull null
        // The same key also belongs to a chat with this person outside the area.
        if (isAccountChat(key)) return@mapNotNull null
        Move(key, NostrProtocol.geoDmConversationKey(pubkey, geohash), pubkey, geohash)
    }
}
