package com.bitchat.android.nostr

import com.bitchat.core.NostrEventDeduplicator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class NostrEventDeduplicatorTest {
    @Test
    fun `isDuplicate flags a repeated event id`() {
        val deduplicator = NostrEventDeduplicator(maxCapacity = 10u)

        assertEquals(false, deduplicator.isDuplicate("event-1"))
        assertEquals(true, deduplicator.isDuplicate("event-1"))
    }

    @Test
    fun `capacity evicts the least recently used event id`() {
        val deduplicator = NostrEventDeduplicator(maxCapacity = 2u)

        deduplicator.isDuplicate("a")
        deduplicator.isDuplicate("b")
        deduplicator.isDuplicate("c") // evicts "a"

        assertTrue(deduplicator.contains("b"))
        assertTrue(deduplicator.contains("c"))
        assertEquals(false, deduplicator.contains("a"))
    }

    @Test
    fun `totalChecks counts every call exactly once under concurrent access`() {
        val deduplicator = NostrEventDeduplicator(maxCapacity = 10_000u)
        val threadCount = 8
        val checksPerThread = 2_000
        val executor = Executors.newFixedThreadPool(threadCount)
        val start = CountDownLatch(1)
        val done = CountDownLatch(threadCount)

        repeat(threadCount) { threadIndex ->
            executor.submit {
                start.await()
                repeat(checksPerThread) { callIndex ->
                    deduplicator.isDuplicate("thread-$threadIndex-event-$callIndex")
                }
                done.countDown()
            }
        }

        start.countDown()
        assertTrue(done.await(10, TimeUnit.SECONDS))
        executor.shutdown()

        assertEquals(
            (threadCount * checksPerThread).toULong(),
            deduplicator.stats().totalChecks
        )
    }
}
