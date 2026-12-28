package com.bitchat.android.net

import com.bitchat.core.TorCircuitHealthFfi
import com.bitchat.core.TorCircuitHealthPolicyFfi

/**
 * Tracks whether Tor currently carries traffic, from the [TorConnectOutcome] of each connect.
 *
 * Outage detection, multi-destination attribution, and Arti restart backoff are delegated to
 * `bitchat-core`.
 */
internal class TorCircuitHealthPolicy {
    internal companion object {
        /** One burst is not enough, because parallel attempts all lose the same circuit. */
        const val FAILURE_THRESHOLD: Int = 3
        const val FAILURE_MIN_SPAN_MS: Long = 20_000L

        /**
         * Failures further apart than this are separate events. Open streams carry traffic without
         * logging anything, so a long silence between two failures is not evidence of an outage.
         */
        const val FAILURE_MAX_GAP_MS: Long = 5 * 60_000L

        const val FIRST_RESTART_AFTER_MS: Long = 5 * 60_000L
        const val MAX_RESTART_INTERVAL_MS: Long = 30 * 60_000L
    }

    private val core = TorCircuitHealthPolicyFfi()

    /** True from the moment an outage is established until an exit answers. */
    val failing: Boolean
        get() = core.failing()

    val circuits: TorCircuits
        get() = core.circuits().let { snap ->
            TorCircuits(
                health = when (snap.health) {
                    TorCircuitHealthFfi.WORKING -> TorCircuitHealth.WORKING
                    TorCircuitHealthFfi.IN_DOUBT -> TorCircuitHealth.IN_DOUBT
                    TorCircuitHealthFfi.FAILING -> TorCircuitHealth.FAILING
                },
                failureRun = snap.failureRun.toInt()
            )
        }

    /** Records that a connect to [destination] was started. Every start is followed by an outcome. */
    fun onStarted(destination: String) {
        core.onStarted(destination)
    }

    /** Records an attempt that ended at [nowMs] and returns true when a restart is due. */
    fun onOutcome(outcome: TorConnectOutcome, nowMs: Long): Boolean =
        core.onOutcome(outcome.toCore(), nowMs.coerceAtLeast(0L).toULong())

    /** Forgets everything, for a session that has nothing to do with the previous one. */
    fun reset() {
        core.reset()
    }

    /** Stopping the proxy drops unfinished attempts without an outcome. An outage continues. */
    fun onProxyStopped() {
        core.onProxyStopped()
    }

    /** Failures on a network that is gone cast no doubt on Tor. An established outage continues. */
    fun onNetworkLost() {
        core.onNetworkLost()
    }
}
