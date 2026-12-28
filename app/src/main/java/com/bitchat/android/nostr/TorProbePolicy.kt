package com.bitchat.android.nostr

import com.bitchat.android.net.TorCircuitHealth
import com.bitchat.core.TorCircuitHealthFfi
import com.bitchat.core.torProbeNextDelayMs

/**
 * When to try a relay for the sake of finding out how Tor is doing.
 *
 * Probe schedule calculation is delegated to `bitchat-core`.
 */
internal object TorProbePolicy {
    /**
     * Enough to try two relays and one of them again, which is what it takes to rule out that a
     * single relay is to blame, plus a spare. Then a lone silent relay is left to its own backoff.
     */
    const val MAX_PROBES_IN_DOUBT: Int = 4

    /** Leaves the ten seconds that Arti gives an exit to answer. */
    const val IN_DOUBT_INTERVAL_MS: Long = 10_000L
    const val FIRST_IN_DOUBT_DELAY_MS: Long = 2_000L

    /** A doubt this old that no relay could be tried for is no longer about the present. */
    const val MAX_DOUBT_MS: Long = 5 * 60_000L

    /** An outage that lasts this long is unlikely to end in the next few seconds. */
    const val LONG_OUTAGE_MS: Long = 5 * 60_000L

    /**
     * Delay before the next probe, or null when there is nothing to find out.
     *
     * @param probes how many relays have been tried since [health] came about
     * @param elapsedMs how long it has lasted
     */
    fun nextDelayMs(
        health: TorCircuitHealth,
        probes: Int,
        elapsedMs: Long,
        inBackground: Boolean
    ): Long? {
        val coreHealth = when (health) {
            TorCircuitHealth.WORKING -> TorCircuitHealthFfi.WORKING
            TorCircuitHealth.IN_DOUBT -> TorCircuitHealthFfi.IN_DOUBT
            TorCircuitHealth.FAILING -> TorCircuitHealthFfi.FAILING
        }
        return torProbeNextDelayMs(
            health = coreHealth,
            probes = probes.coerceAtLeast(0).toUInt(),
            elapsedMs = elapsedMs.coerceAtLeast(0L).toULong(),
            inBackground = inBackground
        )?.toLong()
    }
}
