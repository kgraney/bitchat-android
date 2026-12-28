package com.bitchat.android.nostr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class GeohashConversationMigrationTest {
    private val pubkey = "ab".repeat(32)
    private val oldKey = "nostr_${pubkey.take(16)}"
    private val newKey = NostrProtocol.geoDmConversationKey(pubkey, "u4pruy")

    private fun plan(
        geohashByKey: Map<String, String>,
        pubkeys: Map<String, String>,
        accountChats: Set<String> = emptySet()
    ) = GeohashConversationMigration.plan(geohashByKey, pubkeys::get, accountChats::contains)

    @Test
    fun `a chat under the old key moves to the key of its area`() {
        val move = plan(mapOf(oldKey to "u4pruy"), mapOf(oldKey to pubkey)).single()
        assertEquals(GeohashConversationMigration.Move(oldKey, newKey, pubkey, "u4pruy"), move)
    }

    @Test
    fun `chats that already have the new key stay`() {
        assertTrue(plan(mapOf(newKey to "u4pruy"), mapOf(newKey to pubkey)).isEmpty())
    }

    @Test
    fun `a key that also belongs to an account chat stays`() {
        assertTrue(
            plan(mapOf(oldKey to "u4pruy"), mapOf(oldKey to pubkey), setOf(oldKey)).isEmpty()
        )
    }

    @Test
    fun `a chat whose pubkey is unknown stays`() {
        assertTrue(plan(mapOf(oldKey to "u4pruy"), emptyMap()).isEmpty())
    }
}
