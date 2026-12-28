package com.bitchat.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class MessageSpecialParserTest {
    @Test
    fun `extracts lightning URIs, BOLT11 invoices, and LNURL tokens via bitchat-core`() {
        val invoice = "lnbc10u1pqpzry9x8gf2tvdw0s3jn54khce6mua7lqpzry9x8gf2tvdw0s3jn54khce6mua7l"
        val lnurl = "lnurl1dp68gurn8ghj7um9wfmxjcm99e3k7mf0v9cxj0m385ekvcenxc6r2c35xvukxefcv5mkvv34x5ekzd3ev56nyd3hxqurzepexejxxepnxscrvwfnv9nxzcn9xq6xyefhvgcxxcmyxymnserxfq5fns"
        val text = "pay $invoice or lightning:$lnurl!"

        val tokens = MessageSpecialParser.findLightningTokens(text)

        assertEquals(2, tokens.size)
        assertEquals(MessageSpecialParser.LightningTokenKind.BOLT11, tokens[0].kind)
        assertEquals(invoice, text.substring(tokens[0].start, tokens[0].endExclusive))
        assertEquals("lightning:$invoice", tokens[0].normalizedUri)

        assertEquals(MessageSpecialParser.LightningTokenKind.LIGHTNING_URI, tokens[1].kind)
        assertEquals("lightning:$lnurl", text.substring(tokens[1].start, tokens[1].endExclusive))
        assertEquals("lightning:$lnurl", tokens[1].normalizedUri)
    }

    @Test
    fun `normalizes valid lightning URIs and rejects non-lightning inputs`() {
        val invoice = "LNBC10U1PQPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"
        assertEquals(
            "lightning:${invoice.lowercase()}",
            MessageSpecialParser.normalizeLightningUri(invoice)
        )
        assertNull(MessageSpecialParser.normalizeLightningUri("https://example.com"))
        assertNull(MessageSpecialParser.normalizeLightningUri("   "))
    }
}
