package com.bitchat.android.nostr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test

class NostrPendingEventQueueTest {
    @Test
    fun `empty relay set is not queued`() {
        val queue = NostrPendingEventQueue(capacity = 2)

        assertNull(queue.enqueue(event("empty"), emptyList(), liveLocationToken = null))
        assertEquals(0, queue.size())
    }

    @Test
    fun `capacity evicts the oldest publish`() {
        val queue = NostrPendingEventQueue(capacity = 2)
        queue.enqueue(event("one"), listOf("relay"), liveLocationToken = null)
        queue.enqueue(event("two"), listOf("relay"), liveLocationToken = null)
        queue.enqueue(event("three"), listOf("relay"), liveLocationToken = null)

        assertEquals(
            listOf("two", "three"),
            queue.pendingForRelay("relay").map { it.event.content }
        )
    }

    @Test
    fun `duplicate event publishes retain independent delivery state`() {
        val queue = NostrPendingEventQueue(capacity = 4)
        val signedEvent = event("same")
        val firstId = requireNotNull(
            queue.enqueue(signedEvent, listOf("relay-a", "relay-b"), liveLocationToken = null)
        )
        val secondId = requireNotNull(
            queue.enqueue(signedEvent, listOf("relay-a"), liveLocationToken = null)
        )
        assertNotEquals(firstId, secondId)

        queue.markDelivered(firstId, "relay-a")

        assertEquals(
            listOf(secondId),
            queue.pendingForRelay("relay-a").map { it.queueId }
        )
        assertEquals(
            listOf(firstId),
            queue.pendingForRelay("relay-b").map { it.queueId }
        )

        queue.markDelivered(firstId, "relay-b")
        assertEquals(1, queue.size())
    }

    @Test
    fun `privacy purge retains non-live publishes`() {
        val queue = NostrPendingEventQueue(capacity = 4)
        queue.enqueue(event("manual"), listOf("relay"), liveLocationToken = null)
        queue.enqueue(event("live"), listOf("relay"), liveLocationToken = 42L)

        queue.removeLiveLocationEvents()

        assertEquals(
            listOf("manual"),
            queue.pendingForRelay("relay").map { it.event.content }
        )
    }

    @Test
    fun `removeByOwner cancels only targeted owner entries`() {
        val queue = NostrPendingEventQueue(capacity = 4)
        queue.enqueue(event("bridge-out"), listOf("relay"), liveLocationToken = null, owner = "mesh-bridge-outbound")
        queue.enqueue(event("bridge-relay"), listOf("relay"), liveLocationToken = null, owner = "mesh-bridge")
        queue.enqueue(event("unowned"), listOf("relay"), liveLocationToken = null)

        queue.removeByOwner("mesh-bridge-outbound")

        assertEquals(
            listOf("bridge-relay", "unowned"),
            queue.pendingForRelay("relay").map { it.event.content }
        )
    }

    @Test
    fun `remove drops specific queue entry and pendingForRelay preserves guard`() {
        val queue = NostrPendingEventQueue(capacity = 4)
        var allowed = true
        val guard: () -> Boolean = { allowed }
        val guardedId = requireNotNull(
            queue.enqueue(
                event("guarded"),
                listOf("relay"),
                liveLocationToken = null,
                owner = "mesh-bridge-outbound",
                deliveryGuard = guard
            )
        )
        queue.enqueue(event("other"), listOf("relay"), liveLocationToken = null)

        val pending = queue.pendingForRelay("relay")
        val guardedDelivery = pending.first { it.queueId == guardedId }
        assertEquals("mesh-bridge-outbound", guardedDelivery.owner)
        assertEquals(true, guardedDelivery.deliveryGuard?.invoke())

        allowed = false
        assertEquals(false, guardedDelivery.deliveryGuard?.invoke())

        queue.remove(guardedId)
        assertEquals(
            listOf("other"),
            queue.pendingForRelay("relay").map { it.event.content }
        )
    }

    @Test
    fun `expired entries are pruned before delivery and rejected on enqueue`() {
        var nowMonoMs = 1_000L
        val queue = NostrPendingEventQueue(capacity = 4, monotonicClockMs = { nowMonoMs })

        assertNull(
            queue.enqueue(
                event("already-expired"),
                listOf("relay"),
                liveLocationToken = null,
                expiresAtMonoMs = 1_000L
            )
        )
        queue.enqueue(
            event("short-lived"),
            listOf("relay"),
            liveLocationToken = null,
            expiresAtMonoMs = 5_000L
        )
        queue.enqueue(
            event("long-lived"),
            listOf("relay"),
            liveLocationToken = null,
            expiresAtMonoMs = 20_000L
        )

        assertEquals(2, queue.size())
        nowMonoMs = 5_000L
        assertEquals(
            listOf("long-lived"),
            queue.pendingForRelay("relay").map { it.event.content }
        )
        assertEquals(1, queue.size())

        nowMonoMs = 20_000L
        assertEquals(false, queue.hasPendingFor("relay"))
        assertEquals(0, queue.size())
    }

    @Test
    fun `negative monotonic timestamps preserve expiry ordering across zero`() {
        var nowMonoMs = -10_000L
        val queue = NostrPendingEventQueue(capacity = 4, monotonicClockMs = { nowMonoMs })

        queue.enqueue(event("expires-neg"), listOf("relay"), liveLocationToken = null, expiresAtMonoMs = -5_000L)
        queue.enqueue(event("expires-pos"), listOf("relay"), liveLocationToken = null, expiresAtMonoMs = 5_000L)
        assertEquals(2, queue.size())

        nowMonoMs = -5_000L
        assertEquals(listOf("expires-pos"), queue.pendingForRelay("relay").map { it.event.content })
        assertEquals(1, queue.size())

        nowMonoMs = 5_000L
        assertEquals(false, queue.hasPendingFor("relay"))
        assertEquals(0, queue.size())
    }

    @Test
    fun `in-flight writes are rescued on disconnect until NIP-01 OK arrives`() {
        var nowMonoMs = 1_000L
        val queue = NostrPendingEventQueue(capacity = 4, monotonicClockMs = { nowMonoMs })
        val ev1 = event("unacked")
        val ev2 = event("acked")

        queue.recordInFlightWrite(
            event = ev1,
            encodedMessage = """["EVENT",{}]""",
            relayUrl = "wss://relay.example",
            connectionId = 7L,
            liveLocationToken = null,
            owner = "dm",
            enqueuedAtMonoMs = 1_000L,
            expiresAtMonoMs = 10_000L
        )
        queue.recordInFlightWrite(
            event = ev2,
            encodedMessage = """["EVENT",{}]""",
            relayUrl = "wss://relay.example",
            connectionId = 7L,
            liveLocationToken = null,
            owner = "dm",
            enqueuedAtMonoMs = 1_100L,
            expiresAtMonoMs = 10_000L
        )
        assertEquals(true, queue.hasInFlightFor("wss://relay.example"))

        queue.resolveFireAndForgetOk(ev2.id, "wss://relay.example", accepted = true)
        val rescued = queue.requeueInFlightForConnection(
            relayUrl = "wss://relay.example",
            connectionId = 7L,
            poolStillTracked = true,
            locationAuthorized = true
        )
        assertEquals(1, rescued)
        val pending = queue.pendingForRelay("wss://relay.example")
        assertEquals(listOf(ev1.id), pending.map { it.event.id })
        assertEquals(1, pending.single().retryCount)
        assertEquals("dm", pending.single().owner)
    }

    @Test
    fun `in-flight live-location writes refuse rescue after revocation and cancel by owner`() {
        val queue = NostrPendingEventQueue(capacity = 4, monotonicClockMs = { 1_000L })
        val liveEv = event("live-geo")
        val ownedEv = event("owned-cancel")

        queue.recordInFlightWrite(
            event = liveEv,
            encodedMessage = """["EVENT",{}]""",
            relayUrl = "wss://geo.example",
            connectionId = 1L,
            liveLocationToken = 99L,
            owner = "live-owner"
        )
        queue.recordInFlightWrite(
            event = ownedEv,
            encodedMessage = """["EVENT",{}]""",
            relayUrl = "wss://geo.example",
            connectionId = 1L,
            liveLocationToken = null,
            owner = "bridge-out"
        )
        queue.removeByOwner("bridge-out")

        val rescued = queue.requeueInFlightForConnection(
            relayUrl = "wss://geo.example",
            connectionId = 1L,
            poolStillTracked = true,
            locationAuthorized = false
        )
        assertEquals(0, rescued)
        assertEquals(emptyList<String>(), queue.pendingForRelay("wss://geo.example").map { it.event.id })
    }

    private fun event(content: String): NostrEvent {
        val privateKey = "0".repeat(63) + "1"
        return NostrEvent(
            pubkey = NostrCrypto.derivePublicKey(privateKey),
            createdAt = 1,
            kind = NostrKind.TEXT_NOTE,
            tags = emptyList(),
            content = content
        ).sign(privateKey)
    }
}
