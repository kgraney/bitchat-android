package com.bitchat.android.nostr

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.ByteArrayInputStream

class RelayDirectoryTest {

    @Test
    fun normalizeRelayUrl_lowercasesAndStripsDefaultPortAndTrailingSlash() {
        assertEquals("wss://relay.example.com", RelayDirectory.normalizeRelayUrl("Relay.Example.com:443/"))
        assertEquals("wss://relay.example.com", RelayDirectory.normalizeRelayUrl("WSS://RELAY.EXAMPLE.COM:443"))
        assertEquals("wss://relay.example.com:8443", RelayDirectory.normalizeRelayUrl("wss://relay.example.com:8443/"))
        assertEquals("ws://relay.example.com", RelayDirectory.normalizeRelayUrl("ws://relay.example.com:80/"))
        assertEquals("wss://relay.example.com/nostr/", RelayDirectory.normalizeRelayUrl("wss://relay.example.com/nostr/"))
        assertEquals("wss://rélay.example/Feed?channel=AbC", RelayDirectory.normalizeRelayUrl("WSS://Rélay.Example/Feed?channel=AbC"))
    }

    @Test
    fun parseCsv_deduplicatesEquivalentRelayUrls() {
        val csv = """
            Relay URL,Latitude,Longitude
            relay.example.com,37.77,-122.41
            wss://RELAY.EXAMPLE.COM:443/,37.77,-122.41
            relay.other.com,37.77,-122.41
        """.trimIndent()

        val parsed = RelayDirectory.parseCsv(ByteArrayInputStream(csv.toByteArray()))
        assertEquals(2, parsed.size)
        assertEquals(listOf("wss://relay.example.com", "wss://relay.other.com"), parsed.map { it.url })
    }

    @Test
    fun parseCsv_rejectsBomAndConflictingCoordinatesAllOrNothing() {
        val withBom = "\uFEFFRelay URL,Latitude,Longitude\nrelay.example.com,37.77,-122.41\n"
        assertEquals(emptyList<RelayDirectory.RelayInfo>(), RelayDirectory.parseCsv(ByteArrayInputStream(withBom.toByteArray())))

        val conflicting = """
            Relay URL,Latitude,Longitude
            relay.example.com,37.77,-122.41
            wss://RELAY.EXAMPLE.COM:443/,40.71,-74.00
        """.trimIndent()
        assertEquals(emptyList<RelayDirectory.RelayInfo>(), RelayDirectory.parseCsv(ByteArrayInputStream(conflicting.toByteArray())))

        val legacyOctalSsrf = """
            Relay URL,Latitude,Longitude
            wss://0177.0.0.1,37.77,-122.41
        """.trimIndent()
        assertEquals(emptyList<RelayDirectory.RelayInfo>(), RelayDirectory.parseCsv(ByteArrayInputStream(legacyOctalSsrf.toByteArray())))
    }

    @Test
    fun validateRemoteCsv_enforcesMinEntriesAndAntiEclipseRetention() {
        val smallRemote = "Relay URL,Latitude,Longitude\n" +
            (1..49).joinToString("\n") { "relay-$it.example.com,37.77,-122.41" }
        assertEquals(null, RelayDirectory.validateRemoteCsv(smallRemote.toByteArray(), emptyList()))

        val baselineCsv = "Relay URL,Latitude,Longitude\n" +
            (1..60).joinToString("\n") { "relay-$it.example.com,37.77,-122.41" }
        val baseline = RelayDirectory.validateRemoteCsv(baselineCsv.toByteArray(), emptyList())!!
        assertEquals(60, baseline.size)

        // Replacing >50% of baseline (only 20/60 retained) must fail anti-eclipse check.
        val eclipsedCsv = "Relay URL,Latitude,Longitude\n" +
            (1..20).joinToString("\n") { "relay-$it.example.com,37.77,-122.41" } + "\n" +
            (101..145).joinToString("\n") { "attacker-$it.example.com,37.77,-122.41" }
        assertEquals(null, RelayDirectory.validateRemoteCsv(eclipsedCsv.toByteArray(), baseline))

        // Retaining 40/60 (>= 50%) with exact coordinates passes.
        val validUpdateCsv = "Relay URL,Latitude,Longitude\n" +
            (1..40).joinToString("\n") { "relay-$it.example.com,37.77,-122.41" } + "\n" +
            (201..220).joinToString("\n") { "fresh-$it.example.com,37.77,-122.41" }
        val updated = RelayDirectory.validateRemoteCsv(validUpdateCsv.toByteArray(), baseline)!!
        assertEquals(60, updated.size)
    }

    @Test
    fun decideRemoteCsv_acceptsAListContinuousWithEitherTrustedList() {
        val stale = relays(1..60)
        val bundled = relays(101..160)

        val decision = RelayDirectory.decideRemoteCsv(csv(121..180), listOf(stale, bundled), null, NOW)

        assertEquals(RelayDirectory.RemoteDecision.Accept(relays(121..180)), decision)
    }

    @Test
    fun decideRemoteCsv_adoptsADiscontinuousListOnlyAfterItStayedPublished() {
        val trusted = listOf(relays(1..60))
        val first = RelayDirectory.decideRemoteCsv(csv(101..160), trusted, null, NOW)
        assertEquals(RelayDirectory.RemoteDecision.Hold(NOW), first)

        // The list keeps drifting while it is held, and the wait goes on
        val held = RelayDirectory.HeldList(relays(101..160), NOW)
        val almost = NOW + RelayDirectory.HOLD_PERIOD_MS - 1
        assertEquals(
            RelayDirectory.RemoteDecision.Hold(NOW),
            RelayDirectory.decideRemoteCsv(csv(111..170), trusted, held, almost)
        )
        assertEquals(
            RelayDirectory.RemoteDecision.Accept(relays(111..170)),
            RelayDirectory.decideRemoteCsv(csv(111..170), trusted, held, almost + 1)
        )
    }

    @Test
    fun decideRemoteCsv_restartsTheWaitForAnotherListOrAClockSetBack() {
        val trusted = listOf(relays(1..60))
        val held = RelayDirectory.HeldList(relays(101..160), NOW)
        val later = NOW + 2 * RelayDirectory.HOLD_PERIOD_MS

        assertEquals(
            RelayDirectory.RemoteDecision.Hold(later),
            RelayDirectory.decideRemoteCsv(csv(201..260), trusted, held, later)
        )
        assertEquals(
            RelayDirectory.RemoteDecision.Hold(NOW - 1),
            RelayDirectory.decideRemoteCsv(csv(101..160), trusted, held, NOW - 1)
        )
    }

    @Test
    fun decideRemoteCsv_neverHoldsAnInvalidList() {
        val held = RelayDirectory.HeldList(relays(1..60), 0L)
        assertEquals(
            RelayDirectory.RemoteDecision.Reject,
            RelayDirectory.decideRemoteCsv(csv(1..49), listOf(relays(101..160)), held, NOW)
        )
    }

    private fun csv(ids: IntRange): ByteArray =
        ("Relay URL,Latitude,Longitude\n" +
            ids.joinToString("\n") { "relay-$it.example.com,37.77,-122.41" }).toByteArray()

    private fun relays(ids: IntRange) = RelayDirectory.validateRemoteCsv(csv(ids), emptyList())!!

    private companion object {
        const val NOW = 1_700_000_000_000L
    }
}
