package com.bitchat.android.sync

import android.util.Log
import com.bitchat.android.mesh.BroadcastPacketPolicy
import com.bitchat.android.mesh.MeshPacketUtils
import com.bitchat.android.mesh.PowerManager
import com.bitchat.android.model.FragmentPayload
import com.bitchat.android.model.RequestSyncPacket
import com.bitchat.android.protocol.BinaryProtocol
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.protocol.SpecialRecipients
import com.bitchat.android.util.AppConstants
import com.bitchat.android.util.toHexString
import com.bitchat.core.BitchatPacket as CoreBitchatPacket
import com.bitchat.core.GossipSnapshotPayload
import com.bitchat.core.GossipSyncEngine
import com.bitchat.core.RequestSyncPacket as CoreRequestSyncPacket
import com.bitchat.core.RsrValidation
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Gossip-based synchronization manager backed by shared Rust `bitchat-core`'s [GossipSyncEngine].
 *
 * Delegates per-type gossip stores (ANNOUNCE, historical key-bearing ANNOUNCE with orphan flood
 * protection, 6h MESSAGE, 6h GROUP_MESSAGE, 15m FRAGMENT/FILE_TRANSFER), dependency-closed GCS
 * snapshot construction, rate limiting, unannounced-message retry caps, RSR validation, and sync
 * response planning to `bitchat-core`, while retaining Android coroutine scheduling, durable
 * [GossipMessageArchive] persistence coordination, and dynamic `BOARD_POST` sourcing from
 * [boardPacketsProvider] (kept outside this class in `BoardStore` until expiry).
 *
 * Sends type-scoped sync rounds (primary round for ANNOUNCE + MESSAGE + GROUP_MESSAGE, plus
 * BOARD_POST when everything fits one filter or in a separate round otherwise; targeted fragment
 * sync for active streams; and separate round for FRAGMENT + FILE_TRANSFER) and emits TLV 0x05
 * `sinceTimestamp` whenever the GCS filter could not cover all fresh non-announce candidates.
 */
class GossipSyncManager(
    private val myPeerID: String,
    private val scope: CoroutineScope,
    private val configProvider: ConfigProvider,
    private val hasPeersProvider: () -> Boolean = { true },
    private val syncIntervalProvider: () -> Long = { DEFAULT_SYNC_INTERVAL_MS },
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val syncIntervalFlow: Flow<Long>? = null,
    private val monotonicClockMs: () -> Long = { System.nanoTime() / 1_000_000L },
    private val wallClockMs: () -> Long = { System.currentTimeMillis() },
    private val archive: GossipMessageArchive? = null,
    private val archiveRestoreHandler: ArchiveRestoreHandler? = null,
    /** Live `BOARD_POST` packets. Null on devices that keep no notices, which then ask for none. */
    private val boardPacketsProvider: (() -> List<BitchatPacket>)? = null,
    private val activeFragmentIdsProvider: () -> List<ByteArray> = { emptyList() }
) {
    interface Delegate {
        fun sendPacket(packet: BitchatPacket)
        fun sendPacketToPeer(peerID: String, packet: BitchatPacket)

        /**
         * [sendPacketToPeer] at a pace that leaves room for more urgent traffic. A sync reply can
         * be hundreds of packets, and one that fills the send queue delays or evicts live traffic,
         * handshakes included.
         */
        suspend fun sendBulkToPeer(peerID: String, packet: BitchatPacket) = sendPacketToPeer(peerID, packet)

        fun signPacketForBroadcast(packet: BitchatPacket): BitchatPacket
    }

    interface ArchiveRestoreHandler {
        /**
         * Validates and filters restored archive entries before admission into in-memory sync
         * caches. Fail-closed implementations must verify Ed25519 signatures, identity bindings,
         * and blocklists and return only trusted entries.
         */
        fun validateRestoredArchive(
            snapshot: GossipMessageArchive.ArchiveSnapshot
        ): GossipMessageArchive.ArchiveSnapshot = snapshot

        /**
         * Projects verified restored public messages into local timeline state (e.g. AppStateStore)
         * without triggering live notifications, haptics, or sounds.
         */
        fun onPublicMessagesRestored(snapshot: GossipMessageArchive.ArchiveSnapshot)
    }

    interface ConfigProvider {
        fun seenCapacity(): Int // max packets we sync per request (cap across types)
        fun gcsMaxBytes(): Int
        fun gcsTargetFpr(): Double // percent -> 0.0..1.0
    }

    companion object {
        private const val TAG = "GossipSyncManager"
        const val PUBLIC_MESSAGE_MAX_AGE_MS: Long = BroadcastPacketPolicy.PUBLIC_MESSAGE_MAX_AGE_MS
        const val SHORT_PACKET_MAX_AGE_MS: Long = BroadcastPacketPolicy.SHORT_PACKET_MAX_AGE_MS
        const val PUBLIC_PACKET_FUTURE_SKEW_MS: Long = BroadcastPacketPolicy.PUBLIC_PACKET_FUTURE_SKEW_MS

        const val GROUP_MESSAGE_CAPACITY: Int = 200
        const val FRAGMENT_CAPACITY: Int = 600
        const val FILE_TRANSFER_CAPACITY: Int = 200

        const val MAX_RESPONSES_PER_PEER_WINDOW: Int = 8
        const val RESPONSE_RATE_LIMIT_WINDOW_MS: Long = 30_000L
        private const val MAX_PENDING_SYNC_RESPONSES: Int = 32
        private const val MEDIA_SYNC_EVERY_N_ROUNDS: Int = 3
        /** For notices that need a request of their own. */
        private const val BOARD_SYNC_EVERY_N_ROUNDS: Int = 2

        val PRIMARY_SYNC_TYPES: SyncTypeFlags =
            SyncTypeFlags.PUBLIC_MESSAGES.union(SyncTypeFlags.GROUP_MESSAGE)
        val MEDIA_SYNC_TYPES: SyncTypeFlags = SyncTypeFlags.FRAGMENTS_AND_FILES

        const val DEFAULT_SYNC_INTERVAL_MS: Long = 30_000L
        const val FOREGROUND_LOW_BATTERY_SYNC_INTERVAL_MS: Long = 60_000L

        /**
         * Keep foreground missed-message recovery responsive (30 s default; 60 s under
         * foreground low-battery modes) and reserve 120–300 s scaling for background operation.
         */
        fun recommendedSyncIntervalMs(profile: PowerManager.RuntimePerformanceProfile): Long =
            when {
                profile.isBackground && profile.mode == PowerManager.PowerMode.ULTRA_LOW_POWER -> 300_000L
                profile.isBackground && profile.mode == PowerManager.PowerMode.POWER_SAVER -> 180_000L
                profile.isBackground -> 120_000L
                profile.mode == PowerManager.PowerMode.POWER_SAVER ||
                    profile.mode == PowerManager.PowerMode.ULTRA_LOW_POWER -> FOREGROUND_LOW_BATTERY_SYNC_INTERVAL_MS
                else -> DEFAULT_SYNC_INTERVAL_MS
            }

        private fun peerIdBytes8(peerID: String): ByteArray {
            val raw = MeshPacketUtils.hexStringToByteArray(peerID)
            return if (raw.size == 8) raw else raw.copyOf(8)
        }
    }

    var delegate: Delegate? = null

    private val myPeerIDBytes: ByteArray = peerIdBytes8(myPeerID)
    private val engine: GossipSyncEngine = GossipSyncEngine.withDefaults(myPeerIDBytes)
    private val stateLock = Any()

    // Defaults (configurable constants)
    private val defaultMaxBytes = SyncDefaults.DEFAULT_FILTER_BYTES
    private val defaultFpr = SyncDefaults.DEFAULT_FPR_PERCENT

    // Archive coordination: all file I/O (startup restore, saves, and wipes) runs serialized off
    // the caller/main thread on a SupervisorJob-backed single-threaded IO dispatcher so stop()
    // flushes survive serviceScope teardown.
    private sealed class ArchiveOp(val generation: Long, val revision: Long) {
        class Restore(generation: Long, val clearEpoch: Long) : ArchiveOp(generation, 0L)

        sealed class Write(generation: Long, revision: Long) : ArchiveOp(generation, revision)

        class Save(
            generation: Long,
            revision: Long,
            val snapshot: GossipMessageArchive.ArchiveSnapshot
        ) : Write(generation, revision)

        class Wipe(generation: Long, revision: Long) : Write(generation, revision)
    }

    private enum class ArchiveWriteOutcome { WRITTEN, STALE, FAILED }

    private val archiveRestored = AtomicBoolean(false)
    private var archiveRestoredComplete: Boolean = (archive == null)
    private val excludedRestoreSenders = HashSet<String>()
    private val archiveGeneration = AtomicLong(0L)
    private var inMemoryClearEpoch: Long = 0L
    private var archiveRevision: Long = 0L
    private var archiveScheduledRevision: Long = 0L
    private var archivePersistedRevision: Long = 0L
    private var archivePendingWipe: Boolean = false
    private val archiveOpQueue = ArrayDeque<ArchiveOp>()
    private var archiveDrainJob: Job? = null
    private val archivePrerequisiteLock = Any()
    private var archivePrerequisite: (suspend () -> Unit)? = null
    private var archivePrerequisiteInFlight: CompletableDeferred<Unit>? = null
    @OptIn(ExperimentalCoroutinesApi::class)
    private val archiveIoScope = CoroutineScope(SupervisorJob() + ioDispatcher.limitedParallelism(1))
    private val archiveIoLock = Any()
    private var archiveLastWrittenGeneration: Long = -1L
    private var archiveLastWrittenRevision: Long = 0L

    // GCS payload cache per SyncTypeFlags, invalidated on any packet/config change
    private data class CachedPayload(
        val version: Long,
        val expiresAtWallMs: Long,
        val cap: Int,
        val maxBytes: Int,
        val fpr: Double,
        val gcsPayload: ByteArray,
        val sinceTimestamp: ULong?
    )

    private val stateVersion = AtomicLong(0L)
    private val snapshotCacheLock = Any()
    private val snapshotCache = HashMap<SyncTypeFlags, CachedPayload>()

    private data class PendingSyncResponse(
        val peerID: String,
        val requestedTypes: SyncTypeFlags,
        val request: RequestSyncPacket
    )

    private val pendingSyncResponses = LinkedHashMap<Pair<String, SyncTypeFlags>, PendingSyncResponse>()

    /** One reply job per requesting peer, so a slow link holds up only its own replies. */
    private val responseJobs = HashMap<String, Job>()
    private var periodicJob: Job? = null
    private var cleanupJob: Job? = null
    private val cleanupWakeup = Channel<Unit>(Channel.CONFLATED)

    private fun invalidateSnapshotCache(clearReferences: Boolean = false) {
        stateVersion.incrementAndGet()
        if (clearReferences) {
            synchronized(snapshotCacheLock) {
                snapshotCache.clear()
            }
        }
    }

    fun start() {
        launchArchiveRestoreIfNeeded()

        periodicJob?.cancel()
        var lastTickMonoMs = monotonicClockMs()
        var periodicRoundCount = 0
        periodicJob = scope.launch(ioDispatcher) {
            val intervalFlow = syncIntervalFlow
            if (intervalFlow != null) {
                var firstEmission = true
                intervalFlow.distinctUntilChanged().collectLatest { rawIntervalMs ->
                    if (!firstEmission) {
                        persistArchiveIfDirty()
                    }
                    firstEmission = false
                    val intervalMs = rawIntervalMs.coerceAtLeast(1_000L)
                    while (isActive) {
                        try {
                            val elapsedMs = (monotonicClockMs() - lastTickMonoMs).coerceAtLeast(0L)
                            val remainingMs = (intervalMs - elapsedMs).coerceAtLeast(0L)
                            if (remainingMs > 0L) {
                                delay(remainingMs)
                            }
                            lastTickMonoMs = monotonicClockMs()
                            if (hasPeersProvider()) {
                                periodicRoundCount++
                                sendPeriodicSyncRounds(periodicRoundCount)
                            }
                        } catch (e: CancellationException) { throw e }
                        catch (e: Exception) { Log.e(TAG, "Periodic sync error: ${e.message}") }
                    }
                }
            } else {
                while (isActive) {
                    try {
                        val intervalMs = syncIntervalProvider().coerceAtLeast(1_000L)
                        delay(intervalMs)
                        lastTickMonoMs = monotonicClockMs()
                        if (hasPeersProvider()) {
                            periodicRoundCount++
                            sendPeriodicSyncRounds(periodicRoundCount)
                        }
                    } catch (e: CancellationException) { throw e }
                    catch (e: Exception) { Log.e(TAG, "Periodic sync error: ${e.message}") }
                }
            }
        }

        // Demand-driven maintenance: sleeps with zero wakeups while all stores are empty & clean.
        cleanupJob?.cancel()
        cleanupJob = scope.launch(ioDispatcher) {
            while (isActive) {
                try {
                    if (isMaintenanceIdle()) {
                        cleanupWakeup.receive()
                        continue
                    }
                    delay(AppConstants.Sync.CLEANUP_INTERVAL_MS)
                    pruneExpiredPackets()
                    persistArchiveIfDirty()
                } catch (e: CancellationException) { throw e }
                catch (e: Exception) { Log.e(TAG, "Periodic cleanup error: ${e.message}") }
            }
        }
    }

    @Synchronized
    fun stop() {
        persistNow()
        synchronized(pendingSyncResponses) {
            pendingSyncResponses.clear()
            responseJobs.values.forEach { it.cancel() }
            responseJobs.clear()
        }
        periodicJob?.cancel(); periodicJob = null
        cleanupJob?.cancel(); cleanupJob = null
    }

    @Synchronized
    fun clear(wipeArchive: Boolean = false) {
        synchronized(pendingSyncResponses) {
            pendingSyncResponses.clear()
            responseJobs.values.forEach { it.cancel() }
            responseJobs.clear()
        }
        val wipeJob = synchronized(stateLock) {
            engine.clear()
            if (wipeArchive) {
                val wipeGen = archiveGeneration.incrementAndGet()
                archiveRestored.set(true)
                archiveRestoredComplete = true
                excludedRestoreSenders.clear()
                val nextRev = ++archiveRevision
                if (archive != null) {
                    archiveScheduledRevision = nextRev
                    archivePendingWipe = true
                    scheduleArchiveOpLocked(ArchiveOp.Wipe(wipeGen, nextRev))
                } else {
                    archiveScheduledRevision = nextRev
                    archivePersistedRevision = nextRev
                    archivePendingWipe = false
                    null
                }
            } else {
                inMemoryClearEpoch++
                val currentGen = archiveGeneration.get()
                val hasPendingSaveForCurrentGen = archiveOpQueue.any {
                    it is ArchiveOp.Save && it.generation == currentGen
                }
                if (!hasPendingSaveForCurrentGen) {
                    if (archiveOpQueue.removeAll { it is ArchiveOp.Restore }) {
                        archiveRestored.set(false)
                    }
                }
                if (!archivePendingWipe) {
                    val nextRev = ++archiveRevision
                    archiveScheduledRevision = nextRev
                    archivePersistedRevision = nextRev
                }
                null
            }
        }
        invalidateSnapshotCache(clearReferences = true)
        if (wipeJob != null) {
            cleanupWakeup.trySend(Unit)
            wipeJob.start()
        }
        Log.d(TAG, "Cleared gossip sync caches (wipeArchive=$wipeArchive)")
    }

    /**
     * Registers an asynchronous prerequisite (such as a retiring manager's [awaitArchiveIdle])
     * that must complete before this manager performs any archive restore, save, or wipe I/O.
     */
    fun setArchivePrerequisite(prerequisite: suspend () -> Unit) {
        synchronized(archivePrerequisiteLock) {
            val existing = archivePrerequisite
            archivePrerequisite = if (existing == null) {
                prerequisite
            } else {
                {
                    existing()
                    prerequisite()
                }
            }
        }
    }

    /** Schedules an off-main-thread flush of the dirty public message archive (e.g. on stop/background). */
    fun persistNow(): Job? {
        if (archive == null) return null
        val job = synchronized(stateLock) {
            if (archiveRevision <= archiveScheduledRevision) return null
            val gen = archiveGeneration.get()
            val rev = archiveRevision
            archiveScheduledRevision = rev
            val op = if (archivePendingWipe) {
                ArchiveOp.Wipe(gen, rev)
            } else {
                ArchiveOp.Save(gen, rev, buildArchiveSnapshotLocked())
            }
            scheduleArchiveOpLocked(op)
        }
        job.start()
        return job
    }

    /** Suspends until all previously queued archive restore/save/wipe tasks have completed on [archiveIoScope]. */
    suspend fun awaitArchiveIdle() {
        while (true) {
            val pending = synchronized(stateLock) { archiveDrainJob }
            if (pending != null) {
                pending.start()
                pending.join()
                continue
            }
            val done = CompletableDeferred<Unit>()
            archiveIoScope.launch {
                try {
                    awaitArchivePrerequisite()
                } finally {
                    done.complete(Unit)
                }
            }
            done.await()
            if (synchronized(stateLock) { archiveOpQueue.isEmpty() && archiveDrainJob == null }) {
                return
            }
        }
    }

    fun scheduleInitialSync(delayMs: Long = 5_000L) {
        scope.launch(ioDispatcher) {
            delay(delayMs)
            if (hasPeersProvider()) {
                primaryRequests(isBoardRound = true).forEach(::sendRequestSync)
            }
        }
    }

    fun scheduleInitialSyncToPeer(peerID: String, delayMs: Long = 5_000L) {
        scope.launch(ioDispatcher) {
            delay(delayMs)
            primaryRequests(isBoardRound = true).forEach { sendRequestSyncToPeer(peerID, it) }
        }
    }

    fun onPublicPacketSeen(packet: BitchatPacket) {
        // Notices live in BoardStore (via boardPacketsProvider), and notice fragments are never
        // gossip-synced because board sync serves notices whole.
        if (packet.type == MessageType.BOARD_POST.value) return
        if (packet.type == MessageType.FRAGMENT.value) {
            val fragmentPayload = FragmentPayload.decode(packet.payload) ?: return
            if (!SyncTypeFlags.isSyncableFragmentOriginalType(fragmentPayload.originalType)) return
        }
        val wallNow = wallClockMs().coerceAtLeast(0L).toULong()
        val monoNow = monotonicClockMs().coerceAtLeast(0L).toULong()
        val cap = configProvider.seenCapacity().coerceAtLeast(1).toUInt()

        val outcome = synchronized(stateLock) {
            val res = engine.onPublicPacketSeenAt(
                packet = BinaryProtocol.toCorePacket(packet),
                wallNowMs = wallNow,
                monoNowMs = monoNow,
                seenCapacityOverride = cap
            )
            if (res.archiveDirty && archive != null) {
                archiveRevision++
                archivePendingWipe = false
            }
            res
        }
        if (outcome.cacheInvalidated) {
            invalidateSnapshotCache()
        }
        if (outcome.wakeMaintenance) {
            cleanupWakeup.trySend(Unit)
        }
    }

    private fun sendPeriodicSyncRounds(roundNumber: Int) {
        primaryRequests(isBoardRound = roundNumber % BOARD_SYNC_EVERY_N_ROUNDS == 0)
            .forEach(::sendRequestSync)
        val activeFragmentIds = try {
            activeFragmentIdsProvider()
        } catch (_: Exception) {
            emptyList()
        }
        if (activeFragmentIds.isNotEmpty()) {
            sendTargetedFragmentSync(activeFragmentIds)
        }
        if (hasFreshMediaCandidates() || roundNumber % MEDIA_SYNC_EVERY_N_ROUNDS == 0) {
            sendRequestSync(buildGcsPayload(MEDIA_SYNC_TYPES))
        }
    }

    /**
     * Payloads that ask for public messages and notices, in one request if one filter holds all we
     * have. Android up to 2.2.0 ignores the requested types: a request for notices alone tells it
     * that we have no messages, and it sends all of its own.
     *
     * If they do not fit, `sinceTimestamp` would cut off either old notices or old messages, so
     * notices get a request of their own, only in a round where [isBoardRound] is set.
     */
    private fun primaryRequests(isBoardRound: Boolean): List<ByteArray> {
        if (boardPacketsProvider == null) return listOf(buildGcsPayload(PRIMARY_SYNC_TYPES))
        val types = PRIMARY_SYNC_TYPES.union(SyncTypeFlags.BOARD)
        val everything = buildGcsSnapshot(types)
        if (everything.sinceTimestamp == null) return listOf(everything.encodedPayload)
        return listOfNotNull(
            buildGcsPayload(PRIMARY_SYNC_TYPES),
            if (isBoardRound) buildGcsPayload(SyncTypeFlags.BOARD) else null
        )
    }

    private fun hasFreshMediaCandidates(): Boolean = synchronized(stateLock) {
        engine.hasFreshMediaCandidates(wallClockMs().coerceAtLeast(0L).toULong())
    }

    /**
     * Broadcasts a targeted fragment-only `REQUEST_SYNC` carrying TLV `0x06` (`fragmentIdFilter`)
     * so neighboring peers only resend fragments belonging to currently stalled streams.
     */
    fun sendTargetedFragmentSync(fragmentIds: List<ByteArray>) {
        if (fragmentIds.isEmpty()) return
        val nowMs = wallClockMs().coerceAtLeast(0L).toULong()
        val corePacket = synchronized(stateLock) {
            engine.buildSyncRequest(
                targetPeerId = null,
                typesRaw = SyncTypeFlags.FRAGMENT.rawValue.toULong(),
                fragmentIdFilter = fragmentIds,
                nowMs = nowMs
            )
        }
        val packet = BinaryProtocol.fromCorePacket(corePacket).copy(ttl = AppConstants.SYNC_TTL_HOPS)
        val signed = delegate?.signPacketForBroadcast(packet) ?: packet
        delegate?.sendPacket(signed)
    }

    private fun sendRequestSync(payload: ByteArray) {
        val nowMs = wallClockMs().coerceAtLeast(0L).toULong()
        synchronized(stateLock) {
            engine.registerBroadcastRequest(nowMs)
        }
        val packet = BitchatPacket(
            type = MessageType.REQUEST_SYNC.value,
            senderID = myPeerIDBytes,
            timestamp = nowMs,
            payload = payload,
            ttl = AppConstants.SYNC_TTL_HOPS // neighbors only
        )
        val signed = delegate?.signPacketForBroadcast(packet) ?: packet
        delegate?.sendPacket(signed)
    }

    private fun sendRequestSyncToPeer(peerID: String, payload: ByteArray) {
        val nowMs = wallClockMs().coerceAtLeast(0L).toULong()
        val peerBytes = peerIdBytes8(peerID)
        synchronized(stateLock) {
            engine.registerUnicastRequest(peerBytes, nowMs)
        }
        val packet = BitchatPacket(
            type = MessageType.REQUEST_SYNC.value,
            senderID = myPeerIDBytes,
            recipientID = peerBytes,
            timestamp = nowMs,
            payload = payload,
            ttl = AppConstants.SYNC_TTL_HOPS // neighbor only
        )
        Log.d(TAG, "Sending sync request to $peerID (${payload.size} bytes)")
        val signed = delegate?.signPacketForBroadcast(packet) ?: packet
        delegate?.sendPacketToPeer(peerID, signed)
    }

    /**
     * Validates an inbound packet carrying `isRsr = true` against our active unicast and
     * discovery broadcast `REQUEST_SYNC` windows via `bitchat-core`'s `RequestSyncTracker`.
     * Non-RSR packets always pass this gate.
     */
    fun validateRsr(fromPeerID: String, packet: BitchatPacket): Boolean {
        if (!packet.isRsr && !packet.isSyncReply) return true
        val fragmentOriginalType = if (packet.type == MessageType.FRAGMENT.value) {
            val originalType = FragmentPayload.decode(packet.payload)?.originalType
            if (originalType == null || !SyncTypeFlags.isSyncableFragmentOriginalType(originalType)) {
                Log.w(
                    TAG,
                    "Rejecting RSR fragment with non-syncable originalType=$originalType from ${fromPeerID.take(8)}"
                )
                return false
            }
            originalType
        } else {
            null
        }
        val nowMs = wallClockMs().coerceAtLeast(0L).toULong()
        val decision = synchronized(stateLock) {
            engine.validateRsr(
                responderPeerId = peerIdBytes8(fromPeerID),
                packet = BinaryProtocol.toCorePacket(packet),
                fragmentOriginalType = fragmentOriginalType,
                nowMs = nowMs
            )
        }
        if (decision != RsrValidation.ACCEPTED) {
            Log.w(TAG, "Rejecting RSR packet type=${packet.type} from ${fromPeerID.take(8)} ($decision)")
            return false
        }
        return true
    }

    fun handleRequestSync(fromPeerID: String, request: RequestSyncPacket) {
        val peerBytes = peerIdBytes8(fromPeerID)
        val monoNow = monotonicClockMs().coerceAtLeast(0L).toULong()
        // Per-peer rate limit: max 8 responses per 30s so one peer cannot starve others.
        if (engine.isPeerRateLimited(peerBytes, monoNow)) {
            Log.d(TAG, "Rate-limiting REQUEST_SYNC from ${fromPeerID.take(8)}")
            return
        }

        // Peers that predate typed requests only understand public messages.
        val requestedTypes = request.types ?: SyncTypeFlags.PUBLIC_MESSAGES
        val requesterKey = fromPeerID.lowercase()
        val queueKey = requesterKey to requestedTypes

        synchronized(pendingSyncResponses) {
            val alreadyQueued = queueKey in pendingSyncResponses
            if (!alreadyQueued && !engine.tryConsumePeerResponseQuota(peerBytes, monoNow)) {
                return
            }
            pendingSyncResponses[queueKey] = PendingSyncResponse(fromPeerID, requestedTypes, request)
            while (pendingSyncResponses.size > MAX_PENDING_SYNC_RESPONSES) {
                val oldest = pendingSyncResponses.entries.iterator()
                if (oldest.hasNext()) {
                    oldest.next()
                    oldest.remove()
                } else {
                    break
                }
            }
            if (responseJobs[requesterKey]?.isActive != true) {
                val job = scope.launch(start = CoroutineStart.UNDISPATCHED) { drainSyncResponses(requesterKey) }
                // A short reply can already be finished, and has then unregistered itself.
                if (job.isActive) responseJobs[requesterKey] = job
            }
        }
    }

    private suspend fun drainSyncResponses(requesterKey: String) {
        val context = currentCoroutineContext()
        while (true) {
            val next = synchronized(pendingSyncResponses) {
                // A cancelled job must not unregister the one that replaced it.
                context.ensureActive()
                val queueKey = pendingSyncResponses.keys.firstOrNull { it.first == requesterKey }
                if (queueKey == null) {
                    responseJobs.remove(requesterKey)
                    return
                }
                pendingSyncResponses.remove(queueKey)
            } ?: continue

            val peerBytes = peerIdBytes8(next.peerID)
            val wallNow = wallClockMs().coerceAtLeast(0L).toULong()
            val monoNow = monotonicClockMs().coerceAtLeast(0L).toULong()
            val coreReq = CoreRequestSyncPacket(
                p = next.request.p.coerceIn(0, 255).toUByte(),
                m = next.request.m.coerceIn(1L, 0xFFFF_FFFFL).toUInt(),
                data = next.request.data,
                typesRaw = next.requestedTypes.rawValue.toULong(),
                sinceTimestamp = next.request.sinceTimestamp,
                fragmentIdFilter = next.request.fragmentIdFilter
            )

            val packetsToSend: List<BitchatPacket>
            if (next.requestedTypes.contains(MessageType.BOARD_POST) && boardPacketsProvider != null) {
                val nonBoardRaw = next.requestedTypes.rawValue and SyncTypeFlags.BOARD.rawValue.inv()
                val nonBoardPackets = if (nonBoardRaw != 0L) {
                    val plan = synchronized(stateLock) {
                        val planned = engine.planSyncResponse(
                            fromPeerId = peerBytes,
                            request = coreReq.copy(typesRaw = nonBoardRaw.toULong()),
                            wallNowMs = wallNow,
                            enforceRateLimit = false,
                            monoNowMs = monoNow
                        )
                        if (planned.messagesPruned && archive != null) {
                            archiveRevision++
                        }
                        planned
                    }
                    if (plan.messagesPruned || plan.otherPruned) {
                        invalidateSnapshotCache()
                    }
                    plan.packets.map(BinaryProtocol::fromCorePacket)
                } else {
                    emptyList()
                }
                val boardPackets = planBoardSyncResponse(peerBytes, coreReq, wallNow, monoNow)
                if (nonBoardPackets.isEmpty()) {
                    packetsToSend = boardPackets
                } else if (boardPackets.isEmpty()) {
                    packetsToSend = nonBoardPackets
                } else {
                    val (announces, nonAnnounces) = nonBoardPackets.partition {
                        it.type == MessageType.ANNOUNCE.value
                    }
                    val mergedNonAnnounces = (nonAnnounces + boardPackets).sortedWith(
                        compareBy<BitchatPacket> { it.timestamp }
                            .thenBy { PacketIdUtil.computeIdBytes(it).toHexString() }
                    )
                    packetsToSend = announces + mergedNonAnnounces
                }
            } else {
                val plan = synchronized(stateLock) {
                    val planned = engine.planSyncResponse(
                        fromPeerId = peerBytes,
                        request = coreReq,
                        wallNowMs = wallNow,
                        enforceRateLimit = false,
                        monoNowMs = monoNow
                    )
                    if (planned.messagesPruned && archive != null) {
                        archiveRevision++
                    }
                    planned
                }
                if (plan.messagesPruned || plan.otherPruned) {
                    invalidateSnapshotCache()
                }
                packetsToSend = plan.packets.map(BinaryProtocol::fromCorePacket)
            }

            packetsToSend.forEachIndexed { index, packet ->
                if (index > 0) delay(20L)
                currentCoroutineContext().ensureActive()
                delegate?.sendBulkToPeer(
                    next.peerID,
                    packet.copy(
                        ttl = AppConstants.SYNC_TTL_HOPS,
                        isRsr = true,
                        isSyncReply = true
                    )
                )
            }
        }
    }

    private fun planBoardSyncResponse(
        peerBytes: ByteArray,
        coreReq: CoreRequestSyncPacket,
        wallNow: ULong,
        monoNow: ULong
    ): List<BitchatPacket> {
        val notices = boardPacketsProvider?.invoke().orEmpty()
        if (notices.isEmpty()) return emptyList()
        return GossipSyncEngine.withDefaults(myPeerIDBytes).use { boardEngine ->
            notices.forEach { notice ->
                boardEngine.onPublicPacketSeenAt(
                    packet = BinaryProtocol.toCorePacket(notice),
                    wallNowMs = wallNow,
                    monoNowMs = monoNow,
                    seenCapacityOverride = null
                )
            }
            boardEngine.planSyncResponse(
                fromPeerId = peerBytes,
                request = coreReq.copy(typesRaw = SyncTypeFlags.BOARD.rawValue.toULong()),
                wallNowMs = wallNow,
                enforceRateLimit = false,
                monoNowMs = monoNow
            ).packets.map(BinaryProtocol::fromCorePacket)
        }
    }

    private fun buildArchiveSnapshotLocked(): GossipMessageArchive.ArchiveSnapshot {
        val snap = engine.archiveSnapshot()
        return GossipMessageArchive.ArchiveSnapshot(
            messages = snap.messages.map(BinaryProtocol::fromCorePacket),
            announcements = snap.announcements.map(BinaryProtocol::fromCorePacket)
        )
    }

    // Kept with zero arguments for reflection-based tests (e.g. GossipSyncLoadTest).
    private fun buildGcsPayload(): ByteArray = buildGcsPayload(PRIMARY_SYNC_TYPES)

    fun buildGcsPayload(types: SyncTypeFlags): ByteArray = buildGcsSnapshot(types).encodedPayload

    private fun buildGcsSnapshot(types: SyncTypeFlags): GossipSnapshotPayload {
        val maxBytes = try { configProvider.gcsMaxBytes() } catch (_: Exception) { defaultMaxBytes }
        val fpr = try { configProvider.gcsTargetFpr() } catch (_: Exception) { defaultFpr }
        val configuredCap = configProvider.seenCapacity().coerceAtLeast(1)
        val cap = if (types == MEDIA_SYNC_TYPES) {
            maxOf(configuredCap, FRAGMENT_CAPACITY + FILE_TRANSFER_CAPACITY)
        } else {
            configuredCap
        }
        val now = wallClockMs()
        val wallNow = now.coerceAtLeast(0L).toULong()
        val monoNow = monotonicClockMs().coerceAtLeast(0L).toULong()
        val version = stateVersion.get()

        // Notices change without [stateVersion] changing, so rounds with them are never cached.
        val isCacheable = !types.contains(MessageType.BOARD_POST)
        if (isCacheable) synchronized(snapshotCacheLock) {
            val existing = snapshotCache[types]
            if (existing != null &&
                existing.version == version &&
                now <= existing.expiresAtWallMs &&
                existing.cap == cap &&
                existing.maxBytes == maxBytes &&
                existing.fpr == fpr
            ) {
                return GossipSnapshotPayload(
                    encodedPayload = existing.gcsPayload,
                    earliestExpiryWallMs = existing.expiresAtWallMs.coerceAtLeast(0L).toULong(),
                    includedCount = 0uL,
                    sinceTimestamp = existing.sinceTimestamp,
                    messagesPruned = false
                )
            }
        }

        val boardPackets = if (types.contains(MessageType.BOARD_POST)) {
            boardPacketsProvider?.invoke().orEmpty()
        } else {
            emptyList()
        }

        val built = if (types.contains(MessageType.BOARD_POST) && boardPackets.isNotEmpty()) {
            val nonBoardRaw = types.rawValue and SyncTypeFlags.BOARD.rawValue.inv()
            val carriedNonBoard = if (nonBoardRaw != 0L) {
                collectFreshNonBoardCorePackets(nonBoardRaw, wallNow, monoNow)
            } else {
                emptyList()
            }
            GossipSyncEngine.withDefaults(myPeerIDBytes).use { combined ->
                carriedNonBoard.forEach { pkt ->
                    combined.onPublicPacketSeenAt(
                        packet = pkt,
                        wallNowMs = wallNow,
                        monoNowMs = monoNow,
                        seenCapacityOverride = configuredCap.toUInt()
                    )
                }
                boardPackets.forEach { notice ->
                    combined.onPublicPacketSeenAt(
                        packet = BinaryProtocol.toCorePacket(notice),
                        wallNowMs = wallNow,
                        monoNowMs = monoNow,
                        seenCapacityOverride = configuredCap.toUInt()
                    )
                }
                combined.buildGcsRequestPayload(
                    typesRaw = types.rawValue.toULong(),
                    seenCapacity = configuredCap.toUInt(),
                    gcsMaxBytes = maxBytes.coerceAtLeast(0).toUInt(),
                    gcsTargetFpr = fpr,
                    wallNowMs = wallNow
                )
            }
        } else {
            synchronized(stateLock) {
                val snap = engine.buildGcsRequestPayload(
                    typesRaw = types.rawValue.toULong(),
                    seenCapacity = configuredCap.toUInt(),
                    gcsMaxBytes = maxBytes.coerceAtLeast(0).toUInt(),
                    gcsTargetFpr = fpr,
                    wallNowMs = wallNow
                )
                if (snap.messagesPruned && archive != null) {
                    archiveRevision++
                }
                snap
            }
        }

        val expiresAtWallMs = built.earliestExpiryWallMs.coerceAtMost(Long.MAX_VALUE.toULong()).toLong()
        if (isCacheable) synchronized(snapshotCacheLock) {
            if (stateVersion.get() == version) {
                snapshotCache[types] = CachedPayload(
                    version = version,
                    expiresAtWallMs = expiresAtWallMs,
                    cap = cap,
                    maxBytes = maxBytes,
                    fpr = fpr,
                    gcsPayload = built.encodedPayload,
                    sinceTimestamp = built.sinceTimestamp
                )
            }
        }
        return built
    }

    /**
     * Snapshots current servable non-board packets from [engine] without mutating rate-limit or
     * unannounced-message retry state, so combined `PRIMARY | BOARD` GCS rounds include dynamic
     * notices from [boardPacketsProvider] via `bitchat-core`'s [GossipSyncEngine].
     */
    private fun collectFreshNonBoardCorePackets(
        nonBoardRaw: Long,
        wallNow: ULong,
        monoNow: ULong
    ): List<CoreBitchatPacket> {
        val announceBit = SyncTypeFlags.ANNOUNCE.rawValue
        val hasAnnounce = (nonBoardRaw and announceBit) != 0L
        val nonAnnounceRaw = nonBoardRaw and announceBit.inv()
        val emptyFilter = CoreRequestSyncPacket(
            p = 5u,
            m = 1u,
            data = ByteArray(0),
            typesRaw = 0uL,
            sinceTimestamp = null,
            fragmentIdFilter = null
        )
        val out = ArrayList<CoreBitchatPacket>()
        var invalidated = false
        synchronized(stateLock) {
            if (hasAnnounce) {
                val plan = engine.planSyncResponse(
                    fromPeerId = SpecialRecipients.BROADCAST,
                    request = emptyFilter.copy(typesRaw = announceBit.toULong()),
                    wallNowMs = wallNow,
                    enforceRateLimit = false,
                    monoNowMs = monoNow
                )
                out.addAll(plan.packets)
            }
            if (nonAnnounceRaw != 0L) {
                val plan = engine.planSyncResponse(
                    fromPeerId = SpecialRecipients.BROADCAST,
                    request = emptyFilter.copy(typesRaw = nonAnnounceRaw.toULong()),
                    wallNowMs = wallNow,
                    enforceRateLimit = false,
                    monoNowMs = monoNow
                )
                if (plan.messagesPruned && archive != null) {
                    archiveRevision++
                }
                if (plan.messagesPruned || plan.otherPruned) {
                    invalidated = true
                }
                out.addAll(plan.packets)
            }
        }
        if (invalidated) {
            invalidateSnapshotCache()
        }
        return out
    }

    private fun launchArchiveRestoreIfNeeded() {
        if (archive == null) return
        val job = synchronized(stateLock) {
            if (!archiveRestored.compareAndSet(false, true)) return
            scheduleArchiveOpLocked(ArchiveOp.Restore(archiveGeneration.get(), inMemoryClearEpoch))
        }
        job.start()
    }

    private fun executeRestoreOp(op: ArchiveOp.Restore) {
        val store = archive ?: return
        val now = wallClockMs()
        val rawRestored = synchronized(archiveIoLock) {
            if (archiveGeneration.get() != op.generation) return
            store.loadSnapshot(
                nowMs = now,
                maxAgeMs = PUBLIC_MESSAGE_MAX_AGE_MS,
                maxFutureSkewMs = PUBLIC_PACKET_FUTURE_SKEW_MS
            )
        }
        val validated = try {
            archiveRestoreHandler?.validateRestoredArchive(rawRestored) ?: rawRestored
        } catch (e: Exception) {
            Log.w(TAG, "Failed validating restored gossip archive; failing closed: ${e.message}")
            GossipMessageArchive.ArchiveSnapshot(emptyList(), emptyList())
        }
        val cap = configProvider.seenCapacity().coerceAtLeast(1)
        var addedToMemory = 0
        var uiRestoreSnapshot: GossipMessageArchive.ArchiveSnapshot? = null
        var wakeMaintenance = false
        synchronized(stateLock) {
            if (archiveGeneration.get() != op.generation) return
            archiveRestoredComplete = true
            val excluded = HashSet(excludedRestoreSenders)
            excludedRestoreSenders.clear()

            val filteredMessages = if (excluded.isEmpty()) {
                validated.messages
            } else {
                validated.messages.filter { it.senderID.toHexString() !in excluded }
            }
            val filteredAnnouncements = if (excluded.isEmpty()) {
                validated.announcements
            } else {
                validated.announcements.filter { it.senderID.toHexString() !in excluded }
            }
            val filteredSnapshot = GossipMessageArchive.ArchiveSnapshot(
                messages = filteredMessages,
                announcements = filteredAnnouncements
            )
            val scrubbedInvalidEntries =
                filteredMessages.size < rawRestored.messages.size ||
                    filteredAnnouncements.size < rawRestored.announcements.size
            if (filteredMessages.isEmpty()) {
                if (scrubbedInvalidEntries && inMemoryClearEpoch == op.clearEpoch) {
                    archiveRevision++
                    archivePendingWipe = engine.messagesIsEmpty()
                    wakeMaintenance = true
                }
            } else if (inMemoryClearEpoch == op.clearEpoch) {
                val restored = engine.restoreArchiveSnapshot(
                    restoredMessages = filteredMessages.map(BinaryProtocol::toCorePacket),
                    restoredAnnouncements = filteredAnnouncements.map(BinaryProtocol::toCorePacket),
                    seenCapacity = cap.toUInt(),
                    monoNowMs = monotonicClockMs().coerceAtLeast(0L).toULong()
                )
                addedToMemory = restored.addedCount.toInt()
                if (restored.retainedMessages.isNotEmpty()) {
                    uiRestoreSnapshot = GossipMessageArchive.ArchiveSnapshot(
                        messages = restored.retainedMessages.map(BinaryProtocol::fromCorePacket),
                        announcements = restored.retainedAnnouncements.map(BinaryProtocol::fromCorePacket)
                    )
                }

                if (addedToMemory > 0) {
                    mergeRestoredIntoQueuedSaveLocked(op.generation, filteredSnapshot, cap)
                    if (archivePersistedRevision > 0L) {
                        archiveRevision++
                    }
                }
                if (scrubbedInvalidEntries) {
                    archiveRevision++
                    wakeMaintenance = true
                }
            } else {
                mergeRestoredIntoQueuedSaveLocked(op.generation, filteredSnapshot, cap)
            }
        }
        uiRestoreSnapshot?.let { snapshot ->
            if (archiveGeneration.get() == op.generation) {
                try {
                    archiveRestoreHandler?.onPublicMessagesRestored(snapshot)
                } catch (e: Exception) {
                    Log.w(TAG, "Failed hydrating restored public messages: ${e.message}")
                }
            }
        }
        if (addedToMemory > 0) {
            invalidateSnapshotCache()
            cleanupWakeup.trySend(Unit)
            Log.d(TAG, "Restored $addedToMemory fresh public mesh message(s) from archive")
        } else if (wakeMaintenance) {
            cleanupWakeup.trySend(Unit)
        }
    }

    private fun mergeRestoredIntoQueuedSaveLocked(
        expectedGeneration: Long,
        restored: GossipMessageArchive.ArchiveSnapshot,
        cap: Int
    ) {
        for (i in archiveOpQueue.indices) {
            val queued = archiveOpQueue[i]
            if (queued is ArchiveOp.Save && queued.generation == expectedGeneration) {
                val existingById = LinkedHashMap<String, BitchatPacket>()
                for (packet in queued.snapshot.messages) {
                    existingById[PacketIdUtil.computeIdBytes(packet).toHexString()] = packet
                }
                val merged = LinkedHashMap<String, BitchatPacket>()
                for (packet in restored.messages) {
                    val id = PacketIdUtil.computeIdBytes(packet).toHexString()
                    if (id !in existingById) {
                        merged[id] = packet
                    }
                }
                merged.putAll(existingById)
                while (merged.size > cap) {
                    val it = merged.entries.iterator()
                    if (it.hasNext()) { it.next(); it.remove() } else break
                }

                val retainedSenders = merged.values.mapTo(HashSet()) { it.senderID.toHexString() }
                val mergedAnnouncesBySender = LinkedHashMap<String, BitchatPacket>()
                for (announce in restored.announcements + queued.snapshot.announcements) {
                    val sender = announce.senderID.toHexString()
                    if (sender !in retainedSenders) continue
                    val prev = mergedAnnouncesBySender[sender]
                    if (prev == null || announce.timestamp >= prev.timestamp) {
                        mergedAnnouncesBySender[sender] = announce
                    }
                }
                archiveOpQueue[i] = ArchiveOp.Save(
                    queued.generation,
                    queued.revision,
                    GossipMessageArchive.ArchiveSnapshot(
                        messages = merged.values.toList(),
                        announcements = mergedAnnouncesBySender.values.toList()
                    )
                )
            }
        }
    }

    private fun isArchiveDirty(): Boolean =
        archive != null && synchronized(stateLock) { archiveRevision > archivePersistedRevision }

    private fun isMaintenanceIdle(): Boolean {
        if (isArchiveDirty()) return false
        return synchronized(stateLock) { engine.isEmpty() }
    }

    private fun persistArchiveIfDirty() {
        if (!isArchiveDirty()) return
        persistNow()
    }

    private fun scheduleArchiveOpLocked(op: ArchiveOp): Job {
        when (op) {
            is ArchiveOp.Restore -> {
                archiveOpQueue.removeAll { it is ArchiveOp.Restore }
                archiveOpQueue.addLast(op)
            }
            is ArchiveOp.Save -> {
                archiveOpQueue.removeAll { existing ->
                    if (existing is ArchiveOp.Restore) {
                        existing.generation < op.generation
                    } else {
                        existing.generation < op.generation ||
                            (existing.generation == op.generation && existing.revision <= op.revision)
                    }
                }
                archiveOpQueue.addLast(op)
            }
            is ArchiveOp.Wipe -> {
                archiveOpQueue.removeAll { existing ->
                    existing.generation < op.generation ||
                        (existing.generation == op.generation && existing.revision <= op.revision)
                }
                archiveOpQueue.addLast(op)
            }
        }
        val existing = archiveDrainJob
        if (existing != null && !existing.isCompleted && !existing.isCancelled) {
            return existing
        }
        val job = archiveIoScope.launch(start = CoroutineStart.LAZY) {
            drainArchiveOps()
        }
        archiveDrainJob = job
        return job
    }

    private suspend fun awaitArchivePrerequisite() {
        while (true) {
            val action: Pair<suspend () -> Unit, CompletableDeferred<Unit>>?
            val inFlight: CompletableDeferred<Unit>?
            synchronized(archivePrerequisiteLock) {
                inFlight = archivePrerequisiteInFlight
                if (inFlight == null) {
                    val prereq = archivePrerequisite
                    if (prereq != null) {
                        archivePrerequisite = null
                        val deferred = CompletableDeferred<Unit>()
                        archivePrerequisiteInFlight = deferred
                        action = prereq to deferred
                    } else {
                        action = null
                    }
                } else {
                    action = null
                }
            }
            if (inFlight != null) {
                inFlight.await()
                continue
            }
            if (action == null) return
            try {
                action.first.invoke()
            } finally {
                action.second.complete(Unit)
                synchronized(archivePrerequisiteLock) {
                    if (archivePrerequisiteInFlight === action.second) {
                        archivePrerequisiteInFlight = null
                    }
                }
            }
        }
    }

    private suspend fun drainArchiveOps() {
        val self = currentCoroutineContext()[Job]
        try {
            while (true) {
                awaitArchivePrerequisite()
                val op = synchronized(stateLock) {
                    if (archiveOpQueue.isEmpty()) {
                        if (archiveDrainJob === self) {
                            archiveDrainJob = null
                        }
                        return
                    }
                    archiveOpQueue.removeFirst()
                }
                when (op) {
                    is ArchiveOp.Restore -> executeRestoreOp(op)
                    is ArchiveOp.Write -> executeArchiveOp(op)
                }
            }
        } finally {
            synchronized(stateLock) {
                if (archiveDrainJob === self) {
                    archiveDrainJob = null
                }
            }
        }
    }

    private fun executeArchiveOp(op: ArchiveOp.Write) {
        val store = archive ?: return
        val outcome = synchronized(archiveIoLock) {
            val currentGen = archiveGeneration.get()
            if (currentGen != op.generation) {
                ArchiveWriteOutcome.STALE
            } else if (op.generation < archiveLastWrittenGeneration ||
                (op.generation == archiveLastWrittenGeneration && op.revision <= archiveLastWrittenRevision)
            ) {
                ArchiveWriteOutcome.STALE
            } else {
                val ok = when (op) {
                    is ArchiveOp.Save -> store.saveSnapshot(op.snapshot)
                    is ArchiveOp.Wipe -> store.wipe()
                }
                if (ok) {
                    archiveLastWrittenGeneration = op.generation
                    archiveLastWrittenRevision = op.revision
                    ArchiveWriteOutcome.WRITTEN
                } else {
                    ArchiveWriteOutcome.FAILED
                }
            }
        }

        var shouldWakeMaintenance = false
        synchronized(stateLock) {
            if (archiveGeneration.get() == op.generation) {
                when (outcome) {
                    ArchiveWriteOutcome.WRITTEN -> {
                        if (op.revision > archivePersistedRevision) {
                            archivePersistedRevision = op.revision
                        }
                        if (op is ArchiveOp.Wipe && archiveRevision == op.revision) {
                            archivePendingWipe = false
                        }
                    }
                    ArchiveWriteOutcome.STALE -> Unit
                    ArchiveWriteOutcome.FAILED -> {
                        if (archiveScheduledRevision == op.revision) {
                            archiveScheduledRevision = archivePersistedRevision
                        }
                        shouldWakeMaintenance = true
                    }
                }
            }
        }
        if (shouldWakeMaintenance) {
            cleanupWakeup.trySend(Unit)
        }
    }

    private fun pruneExpiredPackets() {
        val wallNow = wallClockMs().coerceAtLeast(0L).toULong()
        val monoNow = monotonicClockMs().coerceAtLeast(0L).toULong()
        val cap = configProvider.seenCapacity().coerceAtLeast(1).toUInt()

        val result = synchronized(stateLock) {
            engine.pruneExpiredRequests(wallNow)
            val res = engine.pruneExpired(wallNow, monoNow, cap)
            if (res.messagesPruned && archive != null) {
                archiveRevision++
            }
            res
        }
        if (result.staleAnnouncementsPruned > 0UL) {
            Log.d(TAG, "Pruned ${result.staleAnnouncementsPruned} stale announcements")
        }
        if (result.staleAnnouncementsPruned > 0UL || result.messagesPruned || result.otherPruned) {
            invalidateSnapshotCache()
        }
    }

    /** Drops group messages of a peer who announced that they are leaving the mesh. */
    fun removeGroupMessagesFrom(peerID: String) {
        val changed = synchronized(stateLock) {
            engine.removeGroupMessagesFrom(peerIdBytes8(peerID))
        }
        if (changed) invalidateSnapshotCache()
    }

    /**
     * Drops cached public messages, fragments, file transfers, and announcement from a blocked
     * peer, persisting the pruned archive immediately.
     */
    fun removePublicMessagesFrom(peerID: String) {
        val key = peerID.lowercase()
        val peerBytes = peerIdBytes8(peerID)
        val (changed, archiveJob) = synchronized(stateLock) {
            val removed = engine.removePublicMessagesFrom(peerBytes)
            val job = if (archive != null) {
                if (!archiveRestoredComplete) {
                    val currentGen = archiveGeneration.get()
                    excludedRestoreSenders.add(key)
                    if (archiveRestored.compareAndSet(false, true)) {
                        scheduleArchiveOpLocked(ArchiveOp.Restore(currentGen, inMemoryClearEpoch))
                    }
                    val nextRev = ++archiveRevision
                    archiveScheduledRevision = nextRev
                    archivePendingWipe = false
                    scheduleArchiveOpLocked(ArchiveOp.Save(currentGen, nextRev, buildArchiveSnapshotLocked()))
                } else {
                    val nextGen = archiveGeneration.incrementAndGet()
                    val nextRev = ++archiveRevision
                    archiveScheduledRevision = nextRev
                    val snap = buildArchiveSnapshotLocked()
                    archivePendingWipe = snap.messages.isEmpty()
                    val op = if (snap.messages.isEmpty()) {
                        ArchiveOp.Wipe(nextGen, nextRev)
                    } else {
                        ArchiveOp.Save(nextGen, nextRev, snap)
                    }
                    scheduleArchiveOpLocked(op)
                }
            } else {
                val nextRev = ++archiveRevision
                archiveScheduledRevision = nextRev
                archivePersistedRevision = nextRev
                archivePendingWipe = false
                null
            }
            removed to job
        }
        if (changed) {
            invalidateSnapshotCache()
        }
        if (archiveJob != null) {
            cleanupWakeup.trySend(Unit)
            archiveJob.start()
        }
    }

    /**
     * Drops all cached public messages (e.g. when the user runs `/clear` on the main mesh timeline)
     * and wipes the public message archive immediately.
     */
    fun removeAllPublicMessages() {
        val (changed, wipeJob) = synchronized(stateLock) {
            val nextGen = archiveGeneration.incrementAndGet()
            archiveRestored.set(true)
            archiveRestoredComplete = true
            excludedRestoreSenders.clear()
            val hadAny = engine.removeAllPublicMessages()
            val nextRev = ++archiveRevision
            val job = if (archive != null) {
                archiveScheduledRevision = nextRev
                archivePendingWipe = true
                scheduleArchiveOpLocked(ArchiveOp.Wipe(nextGen, nextRev))
            } else {
                archiveScheduledRevision = nextRev
                archivePersistedRevision = nextRev
                archivePendingWipe = false
                null
            }
            hadAny to job
        }
        if (changed) {
            invalidateSnapshotCache(clearReferences = true)
        }
        if (wipeJob != null) {
            cleanupWakeup.trySend(Unit)
            wipeJob.start()
        }
    }

    /**
     * Explicitly removes only the live announcement for [peerID]. Does NOT delete 6-hour public
     * messages from that peer, and preserves their latest announcement as a historical key-bearing
     * prerequisite while any fresh 6-hour message from [peerID] remains cached.
     */
    fun removeAnnouncementForPeer(peerID: String) {
        val removed = synchronized(stateLock) {
            engine.removeAnnouncementForPeer(
                peerId = peerIdBytes8(peerID),
                wallNowMs = wallClockMs().coerceAtLeast(0L).toULong(),
                monoNowMs = monotonicClockMs().coerceAtLeast(0L).toULong(),
                seenCapacityOverride = configProvider.seenCapacity().coerceAtLeast(1).toUInt()
            )
        }
        if (removed) {
            Log.d(TAG, "Removed live announcement for peer $peerID")
            invalidateSnapshotCache()
        }
    }
}
