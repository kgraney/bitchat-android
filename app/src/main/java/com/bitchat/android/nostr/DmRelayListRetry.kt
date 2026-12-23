package com.bitchat.android.nostr

import com.bitchat.core.DmRelayListRetrySchedule as CoreDmRelayListRetrySchedule
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Retries the kind-10050 publication after an attempt no relay confirmed, so one rejection or
 * timeout does not leave the account's inbox list unpublished for the whole session.
 *
 * Backoff schedule & reset semantics delegate to `bitchat-core`.
 */
internal class DmRelayListRetry(
    private val scope: CoroutineScope,
    private val attempt: () -> Unit,
    initialDelayMs: Long = DEFAULT_INITIAL_DELAY_MS,
    maxDelayMs: Long = DEFAULT_MAX_DELAY_MS
) {
    companion object {
        const val DEFAULT_INITIAL_DELAY_MS = 30_000L
        const val DEFAULT_MAX_DELAY_MS = 15 * 60_000L
    }

    private val lock = Any()
    private val schedule = CoreDmRelayListRetrySchedule(
        initialDelayMs.coerceAtLeast(0L).toULong(),
        maxDelayMs.coerceAtLeast(0L).toULong()
    )
    private var pending: Job? = null

    fun onResult(accepted: Boolean) {
        synchronized(lock) {
            pending?.cancel()
            pending = null
            val wait = schedule.onResult(accepted)?.toLong() ?: return
            pending = scope.launch {
                delay(wait)
                attempt()
            }
        }
    }

    fun cancel() {
        synchronized(lock) {
            pending?.cancel()
            pending = null
            schedule.reset()
        }
    }
}
