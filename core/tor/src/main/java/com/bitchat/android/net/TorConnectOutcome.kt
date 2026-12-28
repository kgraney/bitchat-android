package com.bitchat.android.net

import com.bitchat.core.TorConnectOutcomeFfi
import com.bitchat.core.torConnectOutcomeFromLogLine
import com.bitchat.core.torConnectStartedDestination

/**
 * What one connect attempt says about Tor itself, as opposed to about the host it was aimed at.
 *
 * Log parsing is delegated to `bitchat-core`.
 */
internal enum class TorConnectOutcome {
    /** The far end of a circuit replied, whether it opened the stream or refused it. */
    EXIT_ANSWERED,

    /**
     * The request went out on an existing circuit and nothing came back. A dead circuit and a
     * destination that swallows packets look the same from here.
     */
    NO_ANSWER,

    /** Arti used up its own retries without getting a circuit to any exit. */
    NO_CIRCUIT,

    /** The attempt never got as far as testing Tor, or failed in a way this app does not know. */
    INCONCLUSIVE;

    internal fun toCore(): TorConnectOutcomeFfi = when (this) {
        EXIT_ANSWERED -> TorConnectOutcomeFfi.EXIT_ANSWERED
        NO_ANSWER -> TorConnectOutcomeFfi.NO_ANSWER
        NO_CIRCUIT -> TorConnectOutcomeFfi.NO_CIRCUIT
        INCONCLUSIVE -> TorConnectOutcomeFfi.INCONCLUSIVE
    }

    companion object {
        /** The host and port of the attempt that [line] starts, or null for any other line. */
        fun startedDestination(line: String): String? = torConnectStartedDestination(line)

        /** The outcome reported by [line], or null when the line does not end a connect attempt. */
        fun fromLogLine(line: String): TorConnectOutcome? =
            torConnectOutcomeFromLogLine(line)?.let { outcome ->
                when (outcome) {
                    TorConnectOutcomeFfi.EXIT_ANSWERED -> EXIT_ANSWERED
                    TorConnectOutcomeFfi.NO_ANSWER -> NO_ANSWER
                    TorConnectOutcomeFfi.NO_CIRCUIT -> NO_CIRCUIT
                    TorConnectOutcomeFfi.INCONCLUSIVE -> INCONCLUSIVE
                }
            }
    }
}
