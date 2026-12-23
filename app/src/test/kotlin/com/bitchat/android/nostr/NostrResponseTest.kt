package com.bitchat.android.nostr

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NostrResponseTest {

    @Test
    fun parsesClosedResponse() {
        val arr = JsonParser.parseString("""["CLOSED","sub-1","auth-required: login"]""").asJsonArray
        val response = NostrResponse.fromJsonArray(arr)
        assertTrue(response is NostrResponse.Closed)
        response as NostrResponse.Closed
        assertEquals("sub-1", response.subscriptionId)
        assertEquals("auth-required: login", response.message)
    }

    @Test
    fun closedWithoutAReasonStaysUnknown() {
        val arr = JsonParser.parseString("""["CLOSED","sub-1"]""").asJsonArray
        assertTrue(NostrResponse.fromJsonArray(arr) is NostrResponse.Unknown)
    }

    @Test
    fun parsesAuthResponse() {
        val arr = JsonParser.parseString("""["AUTH","challenge-token-123"]""").asJsonArray
        val response = NostrResponse.fromJsonArray(arr)
        assertTrue(response is NostrResponse.Auth)
        assertEquals("challenge-token-123", (response as NostrResponse.Auth).challenge)
    }

    @Test
    fun anEventDatedBeyondIntRangeIsIgnoredNotTruncated() {
        val identity = NostrIdentity.generate()
        val event = com.bitchat.core.nostrSignEvent(
            com.bitchat.core.NostrEvent(
                id = "",
                pubkey = identity.publicKeyHex,
                createdAt = (1L shl 32) + 1_700_000_000L,
                kind = 1u,
                tags = emptyList(),
                content = "synthetic",
                sig = null
            ),
            identity.privateKeyHex
        )
        val json = com.bitchat.core.nostrEventToJson(event)
        val response = NostrResponse.fromJsonArray(JsonParser.parseString("""["EVENT","sub-1",$json]""").asJsonArray)
        assertTrue("$response", response is NostrResponse.Unknown)
        assertEquals(null, NostrEvent.fromJsonString(json))
    }
}
