package com.bitchat.android.nostr

import android.content.Context
import com.bitchat.core.DmRelayEventOutcome
import com.bitchat.core.DmRelayListResolverState as CoreDmRelayListResolverState
import com.bitchat.core.DmRelayLookupRequestOutcome
import com.bitchat.core.DmRelayStartedLookup
import com.bitchat.core.NostrEvent as CoreNostrEvent
import com.bitchat.core.nostrMissedInboxRelays
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Bounded, deduplicated one-shot resolver for NIP-17 kind-10050 recipient DM relay lists.
 *
 * Cooldown gating, concurrency/pending caps, version monotonicity, and kind-10050 signature/URL
 * validation delegate to `bitchat-core`; Android owns coroutine timeouts and waiter delivery.
 */
class DmRelayListResolver internal constructor(
    private val subscribe: (
        filter: NostrFilter,
        id: String,
        targetRelayUrls: List<String>,
        handler: (NostrEvent) -> Unit
    ) -> Unit,
    private val unsubscribe: (String) -> Unit,
    private val peerInteropStore: NostrPeerInteropStore = NostrPeerInteropStore.shared,
    private val scope: CoroutineScope = CoroutineScope(Dispatchers.IO + SupervisorJob()),
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val lookupTimeoutMs: Long = DEFAULT_LOOKUP_TIMEOUT_MS,
    private val queryCooldownMs: Long = DEFAULT_QUERY_COOLDOWN_MS,
    private val relayTargetsProvider: () -> List<String> = { NostrRelayManager.defaultRelays() }
) {
    companion object {
        const val DEFAULT_LOOKUP_TIMEOUT_MS = 4_000L
        const val DEFAULT_QUERY_COOLDOWN_MS = 10 * 60 * 1000L

        @Volatile
        private var INSTANCE: DmRelayListResolver? = null

        fun getInstance(context: Context): DmRelayListResolver {
            val appContext = context.applicationContext
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: DmRelayListResolver(
                    subscribe = { filter, id, targetRelays, handler ->
                        NostrRelayManager.getInstance(appContext).subscribe(
                            filter = filter,
                            id = id,
                            handler = handler,
                            targetRelayUrls = targetRelays,
                            owner = NostrRelayManager.OWNER_BACKGROUND,
                            // An unchanged list comes back as the same event on every lookup.
                            observeOnly = true
                        )
                    },
                    unsubscribe = { id ->
                        NostrRelayManager.getInstance(appContext).unsubscribe(id)
                    }
                ).also { INSTANCE = it }
            }
        }
    }

    private class ActiveHandle(
        val subscriptionId: String,
        var job: Job? = null
    )

    private val lock = Any()
    private val core = CoreDmRelayListResolverState(queryCooldownMs.coerceAtLeast(0L).toULong())
    private val activeHandles = HashMap<String, ActiveHandle>()
    private val waitersByPubkey = HashMap<String, MutableList<(List<String>) -> Unit>>()

    /**
     * Refreshes [pubkeyHex]'s kind-10050 list (subject to the cooldown) and passes the inbox
     * relays that [alreadySentTo] lacks to [deliver], so events already published to the default
     * and cached relays also reach an inbox the recipient only just advertised.
     */
    fun deliverToMissedInboxRelays(
        pubkeyHex: String,
        alreadySentTo: List<String>,
        deliver: (missedRelays: List<String>) -> Unit
    ) {
        resolveIfStale(pubkeyHex) { resolvedRelays ->
            val missedRelays = nostrMissedInboxRelays(resolvedRelays, alreadySentTo)
            if (missedRelays.isNotEmpty()) deliver(missedRelays)
        }
    }

    /**
     * Triggers a bounded one-shot kind-10050 lookup for [pubkeyHex] unless one was performed
     * within [queryCooldownMs].
     */
    fun resolveIfStale(
        pubkeyHex: String,
        onResolved: ((List<String>) -> Unit)? = null
    ): Boolean {
        if (relayTargetsProvider().isEmpty()) return false

        val started = synchronized(lock) {
            when (val outcome = core.requestLookup(pubkeyHex, nowMsUnsigned())) {
                DmRelayLookupRequestOutcome.Skip -> return false
                is DmRelayLookupRequestOutcome.JoinInFlight -> {
                    onResolved?.let { addWaiterLocked(outcome.pubkey, it) }
                    return false
                }
                is DmRelayLookupRequestOutcome.JoinPending -> {
                    onResolved?.let { addWaiterLocked(outcome.pubkey, it) }
                    return false
                }
                is DmRelayLookupRequestOutcome.EnqueuedPending -> {
                    outcome.evictedOldestPubkey?.let { waitersByPubkey.remove(it) }
                    onResolved?.let { addWaiterLocked(outcome.pubkey, it) }
                    return false
                }
                is DmRelayLookupRequestOutcome.StartNow -> {
                    onResolved?.let { addWaiterLocked(outcome.lookup.pubkey, it) }
                    activeHandles[outcome.lookup.pubkey] = ActiveHandle(outcome.lookup.subscriptionId)
                    outcome.lookup
                }
            }
        }
        runLookup(started)
        return true
    }

    private fun nowMsUnsigned(): ULong = clockMs().coerceAtLeast(0L).toULong()

    private fun addWaiterLocked(pubkey: String, waiter: (List<String>) -> Unit) {
        waitersByPubkey.getOrPut(pubkey) { mutableListOf() }.add(waiter)
    }

    private fun runLookup(lookup: DmRelayStartedLookup) {
        val normalized = lookup.pubkey
        val subscriptionId = lookup.subscriptionId
        val lookupGeneration = lookup.generation
        val targets = relayTargetsProvider()
        if (targets.isEmpty()) {
            finishLookup(normalized, subscriptionId)
            return
        }
        val filter = NostrFilter.dmRelayListsFor(listOf(normalized), limit = 1)

        val timeoutJob = scope.launch {
            delay(lookupTimeoutMs)
            finishLookup(normalized, subscriptionId)
        }
        synchronized(lock) {
            val handle = activeHandles[normalized]
            if (handle != null && handle.subscriptionId == subscriptionId) {
                handle.job = timeoutJob
            } else {
                timeoutJob.cancel()
            }
        }

        runCatching {
            subscribe(filter, subscriptionId, targets) { event ->
                val coreEvent = CoreNostrEvent(
                    id = event.id,
                    pubkey = event.pubkey,
                    createdAt = event.createdAt.toLong(),
                    kind = event.kind.toUInt(),
                    tags = event.tags,
                    content = event.content,
                    sig = event.sig
                )
                val resolved: ResolvedTransition? = synchronized(lock) {
                    when (val outcome = core.onEvent(
                        normalized,
                        subscriptionId,
                        lookupGeneration,
                        coreEvent,
                        nowMsUnsigned()
                    )) {
                        DmRelayEventOutcome.Ignored -> null
                        is DmRelayEventOutcome.Resolved -> {
                            val handle = activeHandles.remove(outcome.pubkey)
                            val waiters = waitersByPubkey.remove(outcome.pubkey).orEmpty()
                            outcome.startedNext.forEach { next ->
                                activeHandles[next.pubkey] = ActiveHandle(next.subscriptionId)
                            }
                            ResolvedTransition(
                                pubkey = outcome.pubkey,
                                subscriptionId = outcome.subscriptionId,
                                relays = outcome.relays,
                                jobToCancel = handle?.job,
                                waiters = waiters,
                                startedNext = outcome.startedNext
                            )
                        }
                    }
                }
                if (resolved != null) {
                    resolved.jobToCancel?.cancel()
                    runCatching { unsubscribe(resolved.subscriptionId) }
                    peerInteropStore.recordDmRelays(resolved.relays, resolved.pubkey)
                    val stored = peerInteropStore.dmRelays(resolved.pubkey)
                    resolved.waiters.forEach { waiter -> runCatching { waiter(stored) } }
                    resolved.startedNext.forEach(::runLookup)
                }
            }
        }.onFailure {
            finishLookup(normalized, subscriptionId)
        }
    }

    private data class ResolvedTransition(
        val pubkey: String,
        val subscriptionId: String,
        val relays: List<String>,
        val jobToCancel: Job?,
        val waiters: List<(List<String>) -> Unit>,
        val startedNext: List<DmRelayStartedLookup>
    )

    /** Cancels all active lookups and clears cached query state (called during panic wipe). */
    fun clear() {
        val (clearedSubs, handlesToCancel) = synchronized(lock) {
            val subs = core.clear()
            val handles = activeHandles.values.toList()
            activeHandles.clear()
            waitersByPubkey.clear()
            subs to handles
        }
        handlesToCancel.forEach { it.job?.cancel() }
        clearedSubs.forEach { subId -> runCatching { unsubscribe(subId) } }
    }

    /** Ends the lookup if it is still current and promotes any queued lookups. */
    private fun finishLookup(
        normalizedPubkey: String,
        subscriptionId: String
    ) {
        val (jobToCancel, shouldUnsubscribe, startedNext) = synchronized(lock) {
            val outcome = core.finishLookup(normalizedPubkey, subscriptionId, nowMsUnsigned())
            if (!outcome.removed) {
                return
            }
            val handle = activeHandles.remove(normalizedPubkey)
            waitersByPubkey.remove(normalizedPubkey)
            outcome.startedNext.forEach { next ->
                activeHandles[next.pubkey] = ActiveHandle(next.subscriptionId)
            }
            Triple(handle?.job, true, outcome.startedNext)
        }
        jobToCancel?.cancel()
        if (shouldUnsubscribe) {
            runCatching { unsubscribe(subscriptionId) }
        }
        startedNext.forEach(::runLookup)
    }
}
