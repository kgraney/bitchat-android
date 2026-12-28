package com.bitchat.android.nostr.placefeed

import android.util.Log
import com.bitchat.android.geohash.LiveLocationPrivacyGate
import com.bitchat.android.nostr.NostrEvent
import com.bitchat.android.nostr.NostrFilter
import com.bitchat.android.nostr.NostrIdentity
import com.bitchat.android.nostr.NostrKind
import com.bitchat.android.nostr.NostrProtocol
import com.bitchat.android.nostr.PoWMiningFailedException
import com.bitchat.android.nostr.PoWPreferenceManager
import com.bitchat.android.nostr.toAndroidEvent
import com.bitchat.core.PlaceFeedCellPubkeyEntry
import com.bitchat.core.PlaceFeedMediaAttachment
import com.bitchat.core.PlaceFeedPostFfi
import com.bitchat.core.PlaceFeedReactionToggleActionFfi
import com.bitchat.core.PlaceFeedSession
import com.bitchat.core.PlaceFeedSessionStateFfi
import com.bitchat.core.PlaceFeedThreadReference
import com.bitchat.core.placeFeedComputeCells
import com.bitchat.core.privacyGenerateOpaqueSubscriptionId
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.LinkedHashMap
import java.util.UUID

/** Live reply or reaction targeting one of the user's Place Feed posts. */
data class PlaceFeedEngagementEvent(
    val placeLabel: String,
    val senderNickname: String,
    val body: String,
    val isReaction: Boolean,
    val reactionText: String? = null
)

/**
 * Injectable dependencies for [PlaceFeedManager], mirroring iOS `LocationNotesDependencies`
 * so unit tests can run deterministically on the JVM without real relays or GPS.
 */
data class PlaceFeedDependencies(
    val relayLookup: (geohash: String, count: Int) -> List<String>,
    val subscribe: (
        centerGeohash: String,
        filter: NostrFilter,
        id: String,
        relayUrls: List<String>,
        liveLocationToken: Long?,
        handler: (NostrEvent) -> Unit,
        onEose: () -> Unit
    ) -> String,
    val unsubscribe: (id: String) -> Unit,
    val sendEvent: (event: NostrEvent, relayUrls: List<String>, liveLocationToken: Long?) -> Unit,
    val sendToDefaultRelays: (event: NostrEvent, liveLocationToken: Long?) -> Unit = { _, _ -> },
    /**
     * Opens connections to a cell's geo relays (keeping live-location gating) so events queued
     * for a neighboring cell's relays are actually delivered; the session only connects the center.
     */
    val connectRelaysForCell: (cell: String, liveLocationToken: Long?) -> Unit = { _, _ -> },
    val deriveIdentity: (geohash: String) -> NostrIdentity,
    val publicIdentity: () -> NostrIdentity? = { null },
    val anyRelayConnected: (relayUrls: List<String>) -> Boolean = { true },
    val relayConnectedFlow: () -> Flow<Boolean> = { emptyFlow() },
    /**
     * True when no Nostr relays are connected and a reachable mesh peer advertises
     * `PeerCapabilities.GATEWAY`, allowing offline Place Feed uplink without default-relay fallback.
     */
    val canUplinkViaMesh: () -> Boolean = { false },
    /**
     * Hands a locally signed Place Feed event (`kind 1`, `7`, `5`) to a nearby mesh gateway peer
     * over a `TO_GATEWAY` carrier when target geo relays are disconnected. Returns true only when
     * handed off to a gateway peer.
     */
    val uplinkViaMesh: suspend (event: NostrEvent, geohash: String, liveLocationToken: Long?) -> Boolean = { _, _, _ -> false },
    /**
     * Forwards a verified inbound relay Place Feed event (or locally published online event) to
     * the Internet Gateway engine for `FROM_GATEWAY` mesh rebroadcast when gateway mode is enabled.
     */
    val onRelayEventForGateway: (event: NostrEvent, geohash: String, liveLocationToken: Long?) -> Unit = { _, _, _ -> },
    val includeNeighborCells: () -> Boolean = { PlaceFeedPreferences.includeNeighborCells.value },
    val nowSeconds: () -> Long = { System.currentTimeMillis() / 1000L },
    val verifySignature: (NostrEvent) -> Boolean = { it.isValidSignature() },
    val captureLiveLocationToken: () -> Long? = { LiveLocationPrivacyGate.captureToken() },
    val acceptsLiveLocationToken: (Long) -> Boolean = { LiveLocationPrivacyGate.accepts(it) },
    val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    /** Where inbound Schnorr signatures are checked; kept off the main thread. */
    val verifyDispatcher: CoroutineDispatcher = Dispatchers.Default,
    /** Where the timeline is rebuilt after inbound events; kept off the main thread. */
    val timelineDispatcher: CoroutineDispatcher = Dispatchers.Default,
    /** Shortest time between two timeline updates caused by inbound events. */
    val timelineUpdateIntervalMs: Long = 100L,
    val mainDispatcher: CoroutineDispatcher = Dispatchers.Main.immediate,
    val isPubkeyBlocked: (pubkeyHex: String) -> Boolean = { false },
    val onOwnPostEngagement: (PlaceFeedEngagementEvent) -> Unit = {},
    val logWarn: (String) -> Unit = { msg -> runCatching { Log.w("PlaceFeedManager", msg) } },
    val logError: (String) -> Unit = { msg -> runCatching { Log.e("PlaceFeedManager", msg) } }
)

/**
 * First-class Place Feed manager for Bitchat Android, backed by `bitchat-core`'s sans-I/O
 * [PlaceFeedSession] state machine for timeline ordering, NIP-10 replies, NIP-25 reactions,
 * NIP-09 deletions (including out-of-order backfill suppression), NIP-40 expiration pruning,
 * missing-target fetch planning, `#e` deletion watch planning, and cached-root gateway forwarding.
 */
class PlaceFeedManager internal constructor(
    initialDependencies: PlaceFeedDependencies? = null,
    scopeOverride: CoroutineScope? = null,
    private val registerLiveLocationListener: Boolean = true
) {

    companion object {
        private const val GEO_RELAY_COUNT = 5
        /** Highest NIP-13 difficulty Place Feed mines (matches the settings steps). */
        const val MAX_POW_DIFFICULTY = 20
        private const val NOTES_BACKLOG_LIMIT = 200
        private const val ENGAGEMENT_BACKLOG_LIMIT = 500
        private const val LIVE_MISSING_TARGET_SWEEP_DELAY_MS = 2_000L
        private const val DELETION_WATCH_DELAY_MS = 3_000L
        private const val MISSING_TARGET_FETCH_TIMEOUT_MS = 15_000L
        private const val MAX_REACTION_ID_RETRIES = 8
        private const val INITIAL_LOAD_FALLBACK_MS = 10_000L
        private const val CONNECTIVITY_RETRY_MS = 4_000L
        private const val EXPIRY_PRUNE_INTERVAL_MS = 60_000L

        @Volatile
        private var INSTANCE: PlaceFeedManager? = null

        fun getInstance(): PlaceFeedManager {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: PlaceFeedManager().also { INSTANCE = it }
            }
        }

        fun tryGetInstance(): PlaceFeedManager? = INSTANCE

        internal fun reactionTargetKey(targetId: String, emoji: String): String =
            "$targetId\u0000$emoji"
    }

    /** Atomic cross-thread snapshot read by `BridgeRuntime` for passive gateway injection. */
    private data class GatewaySessionSnapshot(
        val cells: Set<String> = emptySet(),
        val liveLocationToken: Long? = null
    )

    private val session = PlaceFeedSession()

    private var dependencies: PlaceFeedDependencies? = initialDependencies
    private val scope: CoroutineScope = scopeOverride ?: CoroutineScope(
        (initialDependencies?.mainDispatcher ?: Dispatchers.Main.immediate) + SupervisorJob()
    )

    // Published StateFlows for Compose UI
    private val _target = MutableStateFlow<PlaceFeedTarget?>(null)
    val target: StateFlow<PlaceFeedTarget?> = _target.asStateFlow()

    private val _posts = MutableStateFlow<List<PlaceFeedPost>>(emptyList())
    val posts: StateFlow<List<PlaceFeedPost>> = _posts.asStateFlow()

    private val _repliesByRootId = MutableStateFlow<Map<String, List<PlaceFeedPost>>>(emptyMap())
    val repliesByRootId: StateFlow<Map<String, List<PlaceFeedPost>>> = _repliesByRootId.asStateFlow()

    private val _reactionsByPostId = MutableStateFlow<Map<String, List<PlaceFeedReaction>>>(emptyMap())
    val reactionsByPostId: StateFlow<Map<String, List<PlaceFeedReaction>>> = _reactionsByPostId.asStateFlow()

    private val _state = MutableStateFlow(PlaceFeedState.IDLE)
    val state: StateFlow<PlaceFeedState> = _state.asStateFlow()

    private val _initialLoadComplete = MutableStateFlow(false)
    val initialLoadComplete: StateFlow<Boolean> = _initialLoadComplete.asStateFlow()

    private val _error = MutableStateFlow<PlaceFeedError?>(null)
    val error: StateFlow<PlaceFeedError?> = _error.asStateFlow()

    private val _isSending = MutableStateFlow(false)
    val isSending: StateFlow<Boolean> = _isSending.asStateFlow()

    /** True while a post's proof of work is being computed; [cancelMining] stops it. */
    private val _isMining = MutableStateFlow(false)
    val isMining: StateFlow<Boolean> = _isMining.asStateFlow()

    private val _ownPlacePubkey = MutableStateFlow<String?>(null)
    val ownPlacePubkey: StateFlow<String?> = _ownPlacePubkey.asStateFlow()

    private val _ownPublicPubkey = MutableStateFlow<String?>(null)
    val ownPublicPubkey: StateFlow<String?> = _ownPublicPubkey.asStateFlow()

    /**
     * Our per-cell persona pubkeys (lowercase hex -> cell) for the open place and its 8
     * neighbors. Content is signed with the persona of the cell it belongs to, so a reply or
     * reaction to a neighbor-cell post stays recognizably ours from either cell.
     */
    private val _ownCellPubkeys = MutableStateFlow<Map<String, String>>(emptyMap())
    val ownCellPubkeys: StateFlow<Map<String, String>> = _ownCellPubkeys.asStateFlow()

    val ownPlaceIdentitySuffix: String?
        get() = _ownPlacePubkey.value?.takeLast(4)?.lowercase()

    // Internal subscription & coroutine lifecycle state
    private var activeSubscriptionId: String? = null
    private val auxSubscriptionIds = mutableSetOf<String>()
    private val missingTargetTimeouts = mutableMapOf<String, Job>()
    private var engagementSubscriptionId: String? = null
    private var liveMissingTargetSweepJob: Job? = null
    private var deletionWatchSubscriptionId: String? = null
    private var deletionWatchJob: Job? = null
    private var activeLiveLocationToken: Long? = null
    private var activeRelays: List<String> = emptyList()
    private var validGeohashes: Set<String> = emptySet()
    private var subscribedGeohashList: List<String> = emptyList()
    private var isPlaceOpen: Boolean = false
    @Volatile
    private var gatewaySessionSnapshot: GatewaySessionSnapshot = GatewaySessionSnapshot()

    /** Inbound relay traffic for the active subscription, consumed in arrival order. */
    private sealed interface Inbound {
        val subId: String
        data class Event(override val subId: String, val event: NostrEvent) : Inbound
        data class Eose(override val subId: String, val relays: List<String>) : Inbound
    }
    private var inboundChannel: Channel<Inbound>? = null
    private var inboundJob: Job? = null

    private var sessionGeneration = 0L
    private val inFlightJobs = mutableSetOf<Job>()

    /** The send that is computing proof of work, if any. Nothing of it has been published yet. */
    private var miningJob: Job? = null

    /** Raised by every change to the published timeline or state, so older rebuilds are dropped. */
    private var timelineVersion = 0L
    private var timelineDirty = false
    private var timelineJob: Job? = null
    private val inFlightReactionKeys = mutableSetOf<String>()

    /** Test hook: whether a reaction toggle is still being published (repeat taps are ignored meanwhile). */
    @androidx.annotation.VisibleForTesting
    internal fun hasReactionInFlight(): Boolean = inFlightReactionKeys.isNotEmpty()

    private var initialLoadFallbackJob: Job? = null
    private var connectivityRetryJob: Job? = null
    private var relayObserverJob: Job? = null
    private var expiryPruneJob: Job? = null

    init {
        if (registerLiveLocationListener) {
            LiveLocationPrivacyGate.addRevocationListener(::onLiveLocationRevoked)
        }
    }

    fun initialize(dependencies: PlaceFeedDependencies) {
        this.dependencies = dependencies
        startRelayObserver(dependencies)
    }

    private fun startRelayObserver(deps: PlaceFeedDependencies) {
        relayObserverJob?.cancel()
        relayObserverJob = scope.launch {
            var previouslyConnected = false
            deps.relayConnectedFlow().collect { connected ->
                if (connected && !previouslyConnected) {
                    val currentState = _state.value
                    if (currentState == PlaceFeedState.CONNECTING || currentState == PlaceFeedState.LOADING) {
                        if (_target.value != null) {
                            refresh()
                        }
                    }
                }
                previouslyConnected = connected
            }
        }
    }

    private fun onLiveLocationRevoked() {
        val currentTarget = _target.value ?: return
        if (currentTarget.isLiveDerived) {
            scope.launch {
                stopAndClearTarget()
            }
        }
    }

    /**
     * Opens the Place Feed for [geohash]. Must only be called after an explicit user action
     * (opening the Place Feed sheet from the top bar or selecting a place inside it).
     */
    fun openPlace(
        geohash: String,
        locationName: String? = null,
        isLiveDerived: Boolean = false,
        isTeleported: Boolean = false
    ) {
        val deps = dependencies ?: run {
            _error.value = PlaceFeedError.NO_RELAYS
            return
        }
        val normalized = geohash.trim().lowercase()
        if (!PlaceFeedValidation.isValidGeohash(normalized)) {
            deps.logWarn("Rejected invalid Place Feed geohash")
            return
        }

        val token: Long? = if (isLiveDerived) {
            deps.captureLiveLocationToken() ?: run {
                stopAndClearTarget()
                return
            }
        } else {
            null
        }

        val newTarget = PlaceFeedTarget(
            geohash = normalized,
            locationName = locationName,
            isLiveDerived = isLiveDerived,
            isTeleported = isTeleported
        )

        val currentTarget = _target.value
        val includeNeighbors = deps.includeNeighborCells()
        val tokenStillValid = !isLiveDerived || (activeLiveLocationToken != null && deps.acceptsLiveLocationToken(activeLiveLocationToken!!))
        val hasActiveSession = (activeSubscriptionId != null ||
            (isPlaceOpen && activeRelays.isEmpty() &&
                runCatching { deps.relayLookup(normalized, GEO_RELAY_COUNT) }.getOrDefault(emptyList()).isEmpty())) &&
            tokenStillValid

        val needsSubscribe = runCatching {
            session.openPlace(
                geohash = normalized,
                locationName = locationName,
                isLiveDerived = isLiveDerived,
                includeNeighbors = includeNeighbors,
                hasActiveSubscription = hasActiveSession
            )
        }.getOrElse {
            deps.logWarn("Rejected invalid Place Feed geohash")
            return
        }
        if (!needsSubscribe) {
            _target.value = newTarget
            return
        }

        cancelSubscriptionOnly()
        if (token != null && !deps.acceptsLiveLocationToken(token)) {
            stopAndClearTarget()
            return
        }

        if (currentTarget?.geohash != normalized) {
            sessionGeneration++
            cancelMining()
            _ownPlacePubkey.value = null
            _ownCellPubkeys.value = emptyMap()
            _isSending.value = false
        }
        activeLiveLocationToken = token
        _target.value = newTarget
        expiryPruneJob?.cancel()
        expiryPruneJob = null
        _error.value = null
        val desiredCells = session.subscribedGeohashes()
        syncTimelineFromSession()
        resolveOwnIdentities(deps, normalized)
        subscribeCurrentTarget(deps, normalized, desiredCells, token)
    }

    /**
     * Closes active relay subscriptions when the Place Feed sheet is dismissed while keeping
     * the last target metadata clean.
     */
    fun close() {
        isPlaceOpen = false
        gatewaySessionSnapshot = GatewaySessionSnapshot()
        cancelSubscriptionOnly()
        setState(PlaceFeedSessionStateFfi.IDLE)
        _error.value = null
    }

    /**
     * Returns the canonical lowercase geohash cells currently open in Place Feed (center plus
     * neighbors when enabled), or an empty set when Place Feed is closed or live-location consent
     * has been revoked. Thread-safe for cross-dispatcher reads from `BridgeRuntime`.
     */
    fun activeGatewayGeohashes(): Set<String> {
        val snapshot = gatewaySessionSnapshot
        if (snapshot.cells.isEmpty()) return emptySet()
        val token = snapshot.liveLocationToken
        if (token != null) {
            val deps = dependencies ?: return emptySet()
            if (!deps.acceptsLiveLocationToken(token)) return emptySet()
        }
        return snapshot.cells
    }

    /**
     * Injects a Place Feed event (`kind 1`, `7`, `5`) received over an Internet Gateway carrier
     * (`FROM_GATEWAY` or accepted local `TO_GATEWAY`) through the exact same validation, dedup,
     * expiration, and deletion pipeline as relay-received events.
     */
    fun injectGatewayEvent(
        event: NostrEvent,
        geohash: String,
        signatureAlreadyVerified: Boolean = false
    ) {
        val deps = dependencies ?: return
        val normalizedGeohash = geohash.trim().lowercase()
        if (normalizedGeohash.isEmpty()) return
        scope.launch {
            if (!isPlaceOpen || normalizedGeohash !in validGeohashes) return@launch
            val token = activeLiveLocationToken
            if (token != null && !deps.acceptsLiveLocationToken(token)) {
                stopAndClearTarget()
                return@launch
            }
            val generation = sessionGeneration
            if (!signatureAlreadyVerified) {
                val valid = withContext(deps.verifyDispatcher) {
                    runCatching { deps.verifySignature(event) }.getOrDefault(false)
                }
                if (!valid) {
                    deps.logWarn("Rejected gateway Place Feed event with invalid signature")
                    return@launch
                }
            }
            if (!isPlaceOpen || generation != sessionGeneration || normalizedGeohash !in validGeohashes) {
                return@launch
            }
            val postVerifyToken = activeLiveLocationToken
            if (postVerifyToken != null && !deps.acceptsLiveLocationToken(postVerifyToken)) {
                stopAndClearTarget()
                return@launch
            }
            val hasMatchingGeohash = event.tags.any { tag ->
                tag.size >= 2 && tag[0].equals("g", ignoreCase = true) &&
                    tag[1].lowercase() == normalizedGeohash
            }
            if (!hasMatchingGeohash) return@launch
            ingestVerifiedEvent(event, fromRelay = false)
        }
    }

    /**
     * Refreshes the active place feed (pull-to-refresh, retry, or settings change like neighbor cells).
     */
    fun refresh(preserveTimeline: Boolean = false) {
        val deps = dependencies ?: return
        val current = _target.value ?: return
        val token: Long? = if (current.isLiveDerived) {
            deps.captureLiveLocationToken() ?: run {
                stopAndClearTarget()
                return
            }
        } else {
            null
        }

        cancelSubscriptionOnly()
        if (token != null && !deps.acceptsLiveLocationToken(token)) {
            stopAndClearTarget()
            return
        }

        activeLiveLocationToken = token
        val cells = session.prepareRefresh(
            includeNeighbors = deps.includeNeighborCells(),
            preserveTimeline = preserveTimeline
        )
        if (!preserveTimeline || cells != subscribedGeohashList) {
            expiryPruneJob?.cancel()
            expiryPruneJob = null
        }
        _error.value = null
        syncTimelineFromSession()
        resolveOwnIdentities(deps, current.geohash)
        subscribeCurrentTarget(deps, current.geohash, cells, token)
    }

    fun clearError() {
        _error.value = null
    }

    // MARK: - Queries

    fun repliesForRoot(rootId: String): List<PlaceFeedPost> =
        _repliesByRootId.value[rootId.lowercase()] ?: emptyList()

    fun replyCount(rootId: String): Int =
        _repliesByRootId.value[rootId.lowercase()]?.size ?: 0

    fun reactionsForPost(postId: String): List<PlaceFeedReaction> =
        _reactionsByPostId.value[postId.lowercase()] ?: emptyList()

    fun totalReactionCount(postId: String): Int =
        reactionsForPost(postId).sumOf { it.count }

    fun isOwnPubkey(pubkeyHex: String): Boolean {
        val lower = pubkeyHex.lowercase()
        val placeOwn = _ownPlacePubkey.value
        if (placeOwn != null && lower == placeOwn) return true
        val publicOwn = _ownPublicPubkey.value
        if (publicOwn != null && lower == publicOwn) return true
        return lower in _ownCellPubkeys.value || session.isOwnPubkey(lower)
    }

    fun isOwnPost(post: PlaceFeedPost): Boolean = isOwnPubkey(post.pubkey)

    // MARK: - Publishing (Posts, NIP-10 Replies, NIP-25 Reactions, NIP-09 Deletions)

    /**
     * Publishes a kind-1 Place Feed post or NIP-10 reply.
     */
    fun sendPost(
        content: String,
        nickname: String?,
        expiresAtSeconds: Long? = null,
        urgent: Boolean = false,
        teleported: Boolean = _target.value?.isTeleported ?: false,
        replyTo: NostrProtocol.ThreadReference? = null,
        identityMode: PostingIdentityMode = PlaceFeedPreferences.postingIdentityMode.value,
        attachments: List<NostrProtocol.MediaAttachment> = emptyList(),
        powDifficulty: Int? = null,
        onComplete: ((Boolean) -> Unit)? = null
    ) {
        val deps = dependencies ?: run {
            _error.value = PlaceFeedError.NO_RELAYS
            onComplete?.invoke(false)
            return
        }
        val current = _target.value ?: run {
            _error.value = PlaceFeedError.NOT_POSTED
            onComplete?.invoke(false)
            return
        }
        val trimmed = content.trim()
        if (trimmed.isEmpty() || trimmed.length > PlaceFeedValidation.MAX_CONTENT_CHARS) {
            onComplete?.invoke(false)
            return
        }

        val token: Long? = if (current.isLiveDerived) {
            deps.captureLiveLocationToken() ?: run {
                stopAndClearTarget()
                onComplete?.invoke(false)
                return
            }
        } else {
            null
        }

        val postGeohash = replyTo?.let { ref ->
            session.threadGeohash(
                PlaceFeedThreadReference(
                    rootEventId = ref.rootEventID,
                    replyEventId = ref.replyEventID,
                    replyAuthorPubkey = ref.replyAuthorPubkey
                )
            )
        } ?: current.geohash
        val relays = relaysForTarget(deps, current.geohash, postGeohash)
        if (relays.isEmpty() && !deps.canUplinkViaMesh()) {
            setState(PlaceFeedSessionStateFfi.NO_RELAYS)
            _error.value = PlaceFeedError.NO_RELAYS
            onComplete?.invoke(false)
            return
        }

        _isSending.value = true
        _error.value = null
        val generation = sessionGeneration

        launchTracked {
            try {
                val identity = withContext(deps.ioDispatcher) {
                    when (identityMode) {
                        PostingIdentityMode.PLACE_PERSONA -> deps.deriveIdentity(postGeohash)
                        PostingIdentityMode.PUBLIC_IDENTITY -> deps.publicIdentity()
                    }
                }
                if (generation != sessionGeneration) {
                    onComplete?.invoke(false)
                    return@launchTracked
                }
                if (identity == null) {
                    deps.logWarn("Public identity unavailable; refusing to post")
                    _error.value = PlaceFeedError.NOT_POSTED
                    onComplete?.invoke(false)
                    return@launchTracked
                }
                if (token != null && !deps.acceptsLiveLocationToken(token)) {
                    stopAndClearTarget()
                    onComplete?.invoke(false)
                    return@launchTracked
                }

                when (identityMode) {
                    PostingIdentityMode.PLACE_PERSONA ->
                        rememberOwnCellPubkey(identity.publicKeyHex, postGeohash, current.geohash)
                    PostingIdentityMode.PUBLIC_IDENTITY -> _ownPublicPubkey.value = identity.publicKeyHex.lowercase()
                }

                val effectivePow = (powDifficulty ?: run {
                    val settings = PoWPreferenceManager.getCurrentSettings()
                    if (settings.enabled && settings.difficulty > 0) settings.difficulty else 0
                }).coerceIn(0, MAX_POW_DIFFICULTY)

                val event = trackMining(effectivePow) {
                    NostrProtocol.createGeohashTextNote(
                        content = trimmed,
                        geohash = postGeohash,
                        senderIdentity = identity,
                        nickname = PlaceFeedValidation.sanitizeNickname(nickname),
                        expiresAtSeconds = expiresAtSeconds,
                        urgent = urgent,
                        replyTo = replyTo,
                        teleported = teleported,
                        attachments = attachments,
                        createdAtSeconds = deps.nowSeconds().toInt(),
                        powDifficulty = effectivePow
                    )
                }

                if (generation != sessionGeneration) {
                    onComplete?.invoke(false)
                    return@launchTracked
                }
                if (token != null && !deps.acceptsLiveLocationToken(token)) {
                    stopAndClearTarget()
                    onComplete?.invoke(false)
                    return@launchTracked
                }

                val mirrorToDefaults = identityMode == PostingIdentityMode.PUBLIC_IDENTITY && relays.isNotEmpty()
                val published = publishToCell(
                    deps, event, relays, token, cell = postGeohash, centerGeohash = current.geohash
                )
                if (generation != sessionGeneration) {
                    // Another place is open by now, but the post is out: its draft is done with.
                    onComplete?.invoke(published)
                    return@launchTracked
                }
                if (token != null && !deps.acceptsLiveLocationToken(token)) {
                    stopAndClearTarget()
                    onComplete?.invoke(published)
                    return@launchTracked
                }
                if (!published) {
                    _error.value = PlaceFeedError.NOT_POSTED
                    onComplete?.invoke(false)
                    return@launchTracked
                }
                if (mirrorToDefaults) {
                    deps.sendToDefaultRelays(event, token)
                }

                session.recordOptimisticPost(
                    event = event.toCoreEvent(),
                    geohash = postGeohash,
                    nickname = PlaceFeedValidation.sanitizeNickname(nickname),
                    urgent = urgent,
                    teleported = teleported,
                    expiresAtSecs = expiresAtSeconds,
                    replyTo = replyTo?.let {
                        PlaceFeedThreadReference(
                            rootEventId = it.rootEventID,
                            replyEventId = it.replyEventID,
                            replyAuthorPubkey = it.replyAuthorPubkey
                        )
                    },
                    attachments = attachments.map {
                        PlaceFeedMediaAttachment(
                            url = it.url,
                            mimeType = it.mimeType,
                            sha256Hex = it.sha256Hex,
                            sizeBytes = it.sizeBytes?.takeIf { s -> s > 0 }?.toUInt(),
                            dimensions = it.dimensions
                        )
                    }
                )
                syncTimelineFromSession()
                if (expiresAtSeconds != null || session.hasAnyExpiringPost()) {
                    armExpiryPruneTimerIfNeeded()
                }
                _error.value = null
                onComplete?.invoke(true)
            } catch (e: kotlinx.coroutines.CancellationException) {
                onComplete?.invoke(false)
                throw e
            } catch (e: PoWMiningFailedException) {
                deps.logWarn("Place Feed proof of work did not finish")
                // On another place by now, it would read as if something had failed there.
                if (generation == sessionGeneration) _error.value = PlaceFeedError.POW_TIMED_OUT
                onComplete?.invoke(false)
            } catch (e: Exception) {
                deps.logError("Failed to publish Place Feed post: ${e.message}")
                if (generation == sessionGeneration) _error.value = PlaceFeedError.NOT_POSTED
                onComplete?.invoke(false)
            } finally {
                if (generation == sessionGeneration) {
                    _isSending.value = false
                }
            }
        }
    }

    /** Stops a post whose proof of work is still being computed. It is not published. */
    fun cancelMining() {
        miningJob?.cancel()
    }

    private suspend fun <T> trackMining(difficulty: Int, block: suspend () -> T): T {
        if (difficulty <= 0) return block()
        val job = currentCoroutineContext().job
        miningJob = job
        _isMining.value = true
        try {
            return block()
        } finally {
            if (miningJob === job) {
                miningJob = null
                _isMining.value = false
            }
        }
    }

    /**
     * Toggles a NIP-25 emoji reaction on [post].
     * Adding publishes kind-7; removing removes locally and emits geohash-tagged NIP-09 kind-5.
     */
    fun toggleReaction(emoji: String, post: PlaceFeedPost) {
        val deps = dependencies ?: return
        val current = _target.value ?: return
        val normalizedEmoji = NostrProtocol.normalizeReactionContent(emoji) ?: return

        val token: Long? = if (current.isLiveDerived) {
            deps.captureLiveLocationToken() ?: run {
                stopAndClearTarget()
                return
            }
        } else {
            null
        }

        val targetGeohash = post.geohash.ifEmpty { current.geohash }
        val relays = relaysForTarget(deps, current.geohash, targetGeohash)
        if (relays.isEmpty() && !deps.canUplinkViaMesh()) {
            setState(PlaceFeedSessionStateFfi.NO_RELAYS)
            _error.value = PlaceFeedError.NO_RELAYS
            return
        }

        val targetId = post.id.lowercase()
        val key = reactionTargetKey(targetId, normalizedEmoji)
        if (!inFlightReactionKeys.add(key)) return
        val generation = sessionGeneration

        launchTracked {
            try {
                val placeIdentity = withContext(deps.ioDispatcher) {
                    deps.deriveIdentity(targetGeohash)
                }
                val publicIdentity = withContext(deps.ioDispatcher) {
                    runCatching { deps.publicIdentity() }.getOrNull()
                }
                if (generation != sessionGeneration) return@launchTracked
                if (token != null && !deps.acceptsLiveLocationToken(token)) {
                    stopAndClearTarget()
                    return@launchTracked
                }

                val ownPlaceHex = placeIdentity.publicKeyHex.lowercase()
                rememberOwnCellPubkey(ownPlaceHex, targetGeohash, current.geohash)
                val publicHex = publicIdentity?.publicKeyHex?.lowercase()
                publicHex?.let { _ownPublicPubkey.value = it }

                val plan = session.planReactionToggle(
                    emoji = normalizedEmoji,
                    postId = targetId,
                    postGeohash = targetGeohash,
                    ownTargetCellPubkey = ownPlaceHex,
                    ownPublicPubkey = publicHex
                ) ?: return@launchTracked

                when (plan) {
                    is PlaceFeedReactionToggleActionFfi.Remove -> {
                        val signer: NostrIdentity? = when {
                            plan.actorPubkey == ownPlaceHex -> placeIdentity
                            plan.isPublicIdentity -> publicIdentity
                            else -> {
                                val cell = plan.actorCell ?: _ownCellPubkeys.value[plan.actorPubkey]
                                val derived = cell?.let {
                                    withContext(deps.ioDispatcher) { runCatching { deps.deriveIdentity(it) }.getOrNull() }
                                }
                                if (generation != sessionGeneration) return@launchTracked
                                derived?.takeIf { it.publicKeyHex.equals(plan.actorPubkey, ignoreCase = true) }
                            }
                        }
                        if (signer == null) {
                            _error.value = PlaceFeedError.REACTION_FAILED
                            return@launchTracked
                        }

                        var allPublished = true
                        for ((idx, reactionEventId) in plan.reactionEventIds.withIndex()) {
                            val deletion = NostrProtocol.createDeleteEvent(
                                eventID = reactionEventId,
                                senderIdentity = signer,
                                geohash = plan.targetGeohash,
                                createdAtSeconds = deps.nowSeconds().toInt()
                            )
                            if (generation != sessionGeneration) return@launchTracked
                            if (token != null && !deps.acceptsLiveLocationToken(token)) {
                                stopAndClearTarget()
                                return@launchTracked
                            }
                            val published = publishToCell(
                                deps, deletion, relays, token, cell = plan.targetGeohash, centerGeohash = current.geohash
                            )
                            if (generation != sessionGeneration) return@launchTracked
                            if (token != null && !deps.acceptsLiveLocationToken(token)) {
                                stopAndClearTarget()
                                return@launchTracked
                            }
                            if (!published) {
                                allPublished = false
                                continue
                            }
                            if (plan.isPublicIdentity && relays.isNotEmpty()) {
                                deps.sendToDefaultRelays(deletion, token)
                            }
                            val isLast = idx == plan.reactionEventIds.lastIndex
                            session.recordRetractedReactionEvent(
                                targetId = plan.targetId,
                                emoji = plan.emoji,
                                actorPubkey = plan.actorPubkey,
                                reactionEventId = reactionEventId,
                                finalizeRemoval = isLast && allPublished
                            )
                        }
                        if (allPublished) {
                            if (plan.reactionEventIds.isEmpty()) {
                                session.recordRetractedReactionEvent(
                                    targetId = plan.targetId,
                                    emoji = plan.emoji,
                                    actorPubkey = plan.actorPubkey,
                                    reactionEventId = "",
                                    finalizeRemoval = true
                                )
                            }
                            syncTimelineFromSession()
                        } else {
                            syncTimelineFromSession()
                            _error.value = PlaceFeedError.REACTION_FAILED
                        }
                    }

                    is PlaceFeedReactionToggleActionFfi.Add -> {
                        var createdAt = deps.nowSeconds().toInt()
                        var reactionEvent = NostrProtocol.createGeohashReactionEvent(
                            emoji = plan.emoji,
                            targetEventID = plan.targetId,
                            targetAuthorPubkey = post.pubkey,
                            geohash = plan.targetGeohash,
                            senderIdentity = placeIdentity,
                            createdAtSeconds = createdAt
                        )
                        var attempts = 0
                        while (session.isDeleted(reactionEvent.id) && attempts < MAX_REACTION_ID_RETRIES) {
                            attempts++
                            createdAt++
                            reactionEvent = NostrProtocol.createGeohashReactionEvent(
                                emoji = plan.emoji,
                                targetEventID = plan.targetId,
                                targetAuthorPubkey = post.pubkey,
                                geohash = plan.targetGeohash,
                                senderIdentity = placeIdentity,
                                createdAtSeconds = createdAt
                            )
                        }
                        check(!session.isDeleted(reactionEvent.id)) { "reaction toggled too fast" }
                        if (generation != sessionGeneration) return@launchTracked
                        if (token != null && !deps.acceptsLiveLocationToken(token)) {
                            stopAndClearTarget()
                            return@launchTracked
                        }
                        val published = publishToCell(
                            deps, reactionEvent, relays, token, cell = plan.targetGeohash, centerGeohash = current.geohash
                        )
                        if (generation != sessionGeneration) return@launchTracked
                        if (token != null && !deps.acceptsLiveLocationToken(token)) {
                            stopAndClearTarget()
                            return@launchTracked
                        }
                        if (!published) {
                            _error.value = PlaceFeedError.REACTION_FAILED
                            return@launchTracked
                        }
                        session.recordOptimisticReactionAdded(
                            targetId = plan.targetId,
                            emoji = plan.emoji,
                            actorPubkey = ownPlaceHex,
                            reactionEventId = reactionEvent.id.lowercase()
                        )
                        syncTimelineFromSession()
                    }
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                deps.logError("Failed to toggle reaction: ${e.message}")
                _error.value = PlaceFeedError.REACTION_FAILED
            } finally {
                inFlightReactionKeys.remove(key)
            }
        }
    }

    /**
     * Emits a NIP-09 kind-5 deletion for one of our own posts or replies and removes it locally.
     */
    fun deletePost(post: PlaceFeedPost) {
        val deps = dependencies ?: return
        val current = _target.value ?: return
        if (!isOwnPost(post)) return

        val token: Long? = if (current.isLiveDerived) {
            deps.captureLiveLocationToken() ?: run {
                stopAndClearTarget()
                return
            }
        } else {
            null
        }

        val targetGeohash = post.geohash.ifEmpty { current.geohash }
        val relays = relaysForTarget(deps, current.geohash, targetGeohash)
        if (relays.isEmpty() && !deps.canUplinkViaMesh()) {
            setState(PlaceFeedSessionStateFfi.NO_RELAYS)
            _error.value = PlaceFeedError.NO_RELAYS
            return
        }

        val generation = sessionGeneration
        launchTracked {
            try {
                val usedPublicHandle = _ownPublicPubkey.value?.let { post.pubkey.equals(it, ignoreCase = true) } == true
                val authorCell = _ownCellPubkeys.value[post.pubkey.lowercase()] ?: targetGeohash
                val identity = withContext(deps.ioDispatcher) {
                    if (usedPublicHandle) {
                        deps.publicIdentity()
                    } else {
                        deps.deriveIdentity(authorCell)
                    }
                }
                if (generation != sessionGeneration) return@launchTracked
                if (identity == null || !identity.publicKeyHex.equals(post.pubkey, ignoreCase = true)) {
                    deps.logWarn("Signing key for Place Feed deletion unavailable")
                    _error.value = PlaceFeedError.NOT_DELETED
                    return@launchTracked
                }
                if (token != null && !deps.acceptsLiveLocationToken(token)) {
                    stopAndClearTarget()
                    return@launchTracked
                }

                val deletion = NostrProtocol.createDeleteEvent(
                    eventID = post.id,
                    senderIdentity = identity,
                    geohash = targetGeohash,
                    createdAtSeconds = deps.nowSeconds().toInt()
                )
                if (generation != sessionGeneration) return@launchTracked
                if (token != null && !deps.acceptsLiveLocationToken(token)) {
                    stopAndClearTarget()
                    return@launchTracked
                }
                val published = publishToCell(
                    deps, deletion, relays, token,
                    cell = targetGeohash,
                    centerGeohash = current.geohash
                )
                if (generation != sessionGeneration) return@launchTracked
                if (token != null && !deps.acceptsLiveLocationToken(token)) {
                    stopAndClearTarget()
                    return@launchTracked
                }
                if (!published) {
                    _error.value = PlaceFeedError.NOT_DELETED
                    return@launchTracked
                }
                if (usedPublicHandle && relays.isNotEmpty()) {
                    deps.sendToDefaultRelays(deletion, token)
                }

                session.recordOptimisticPostDeleted(post.id.lowercase())
                syncTimelineFromSession()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                deps.logError("Failed to delete post: ${e.message}")
                _error.value = PlaceFeedError.NOT_DELETED
            }
        }
    }

    // MARK: - Inbound Event Processing

    /** Applies an event whose signature has already been verified. Main thread only. */
    private fun ingestVerifiedEvent(
        event: NostrEvent,
        fromRelay: Boolean = true,
        allowHistoricalGatewayForward: Boolean = false
    ) {
        val deps = dependencies ?: return
        val token = activeLiveLocationToken
        if (token != null && !deps.acceptsLiveLocationToken(token)) {
            stopAndClearTarget()
            return
        }

        val blocked = deps.isPubkeyBlocked(event.pubkey.lowercase())
        val outcome = session.ingestVerifiedEvent(
            event = event.toCoreEvent(),
            fromRelay = fromRelay,
            allowHistoricalGatewayForward = allowHistoricalGatewayForward,
            isSenderBlocked = blocked,
            nowSecs = deps.nowSeconds()
        )
        if (!outcome.accepted) return

        if (outcome.timelineChanged || _state.value != session.state().toAndroidState()) {
            scheduleTimelineSync()
        }
        if (outcome.needsExpiryTimer) {
            armExpiryPruneTimerIfNeeded()
        }
        outcome.engagementNotification?.let { notif ->
            runCatching {
                deps.onOwnPostEngagement(
                    PlaceFeedEngagementEvent(
                        placeLabel = notif.placeLabel,
                        senderNickname = notif.senderNickname,
                        body = notif.body,
                        isReaction = notif.isReaction,
                        reactionText = notif.reactionText
                    )
                )
            }
        }
        if (outcome.gatewayForwards.isNotEmpty()) {
            val currentToken = activeLiveLocationToken
            if (currentToken == null || deps.acceptsLiveLocationToken(currentToken)) {
                for (fwd in outcome.gatewayForwards) {
                    runCatching {
                        deps.onRelayEventForGateway(fwd.event.toAndroidEvent(), fwd.geohash, currentToken)
                    }.onFailure {
                        deps.logWarn("Failed to forward Place Feed event to gateway: ${it.message}")
                    }
                }
            }
        }
    }

    // MARK: - Expiry Pruning

    /**
     * Drops posts and replies whose NIP-40 expiration timestamp has passed.
     * Evicted IDs stay tracked in [PlaceFeedSession] so relay replays cannot resurrect them.
     */
    fun pruneExpiredPosts() {
        val deps = dependencies ?: return
        val evicted = session.pruneExpiredPosts(deps.nowSeconds())
        if (evicted > 0u) {
            syncTimelineFromSession()
        }
        disarmExpiryPruneTimerIfNotNeeded()
    }

    // MARK: - Panic Wipe

    /**
     * Panic-wipe hook: cancels subscriptions, stops timers, wipes all in-memory posts/replies/
     * reactions/deletions/identity caches, clears Place Feed preferences and media cache.
     */
    fun resetForPanic() {
        sessionGeneration++
        inFlightJobs.toList().forEach { it.cancel() }
        inFlightJobs.clear()
        inFlightReactionKeys.clear()
        _isSending.value = false
        stopAndClearTarget()
        session.resetAll()
        syncTimelineFromSession()
        _ownPlacePubkey.value = null
        _ownPublicPubkey.value = null
        _ownCellPubkeys.value = emptyMap()
        PlaceFeedPreferences.clearAll()
        PlaceFeedMediaService.clearCache()
    }

    // MARK: - Internal Subscription & State Helpers

    private fun subscribeCurrentTarget(
        deps: PlaceFeedDependencies,
        centerGeohash: String,
        cells: List<String>,
        token: Long?
    ) {
        setState(PlaceFeedSessionStateFfi.LOADING)
        _initialLoadComplete.value = false
        _error.value = null
        subscribedGeohashList = cells
        validGeohashes = cells.toSet()
        isPlaceOpen = true
        gatewaySessionSnapshot = GatewaySessionSnapshot(cells = validGeohashes, liveLocationToken = token)

        val relays = runCatching { deps.relayLookup(centerGeohash, GEO_RELAY_COUNT) }.getOrDefault(emptyList())
        if (relays.isEmpty()) {
            activeRelays = emptyList()
            finishLoadingWithoutRelays(PlaceFeedSessionStateFfi.NO_RELAYS)
            _error.value = PlaceFeedError.NO_RELAYS
            return
        }

        activeRelays = relays

        val subId = newSubscriptionId()
        activeSubscriptionId = subId
        val inbound = startInboundConsumer(deps)

        try {
            subscribeInto(
                deps, inbound, centerGeohash, relays, token, subId,
                NostrFilter.placeFeedNotes(cells, NOTES_BACKLOG_LIMIT)
            )
            val engagementId = newSubscriptionId()
            engagementSubscriptionId = engagementId
            auxSubscriptionIds.add(engagementId)
            subscribeInto(
                deps, inbound, centerGeohash, relays, token, engagementId,
                NostrFilter.placeFeedEngagement(cells, ENGAGEMENT_BACKLOG_LIMIT)
            )
        } catch (e: Exception) {
            deps.logError("Failed to subscribe to Place Feed: ${e.message}")
            _error.value = PlaceFeedError.NO_RELAYS
            finishLoadingWithoutRelays(PlaceFeedSessionStateFfi.CONNECTING)
            scheduleConnectivityRetry(deps, relays)
            return
        }

        initialLoadFallbackJob?.cancel()
        initialLoadFallbackJob = scope.launch {
            delay(INITIAL_LOAD_FALLBACK_MS)
            if (activeSubscriptionId == subId && !_initialLoadComplete.value) {
                handleEose(deps, relays)
            }
        }
    }

    private fun newSubscriptionId(): String = privacyGenerateOpaqueSubscriptionId("pfeed")

    private fun isLiveSubscription(subId: String): Boolean =
        subId == activeSubscriptionId || subId in auxSubscriptionIds

    private fun subscribeInto(
        deps: PlaceFeedDependencies,
        inbound: Channel<Inbound>,
        centerGeohash: String,
        relays: List<String>,
        token: Long?,
        subId: String,
        filter: NostrFilter
    ) {
        deps.subscribe(
            centerGeohash,
            filter,
            subId,
            relays,
            token,
            { event -> inbound.trySend(Inbound.Event(subId, event)) },
            { inbound.trySend(Inbound.Eose(subId, relays)) }
        )
    }

    private fun requestMissingTargets(
        deps: PlaceFeedDependencies,
        relays: List<String>,
        isLiveSweep: Boolean = false
    ) {
        val inbound = inboundChannel ?: return
        val center = _target.value?.geohash ?: return
        val subId = newSubscriptionId()
        val ids = session.startMissingTargetFetch(subId, isLiveSweep)
        if (ids.isEmpty()) return

        auxSubscriptionIds.add(subId)
        try {
            subscribeInto(
                deps, inbound, center, relays, activeLiveLocationToken, subId,
                NostrFilter.placeFeedNotesById(ids)
            )
        } catch (e: Exception) {
            deps.logWarn("Failed to request missing Place Feed posts: ${e.message}")
            session.rollbackMissingTargetFetch(subId)
            auxSubscriptionIds.remove(subId)
            return
        }
        missingTargetTimeouts[subId] = scope.launch {
            delay(MISSING_TARGET_FETCH_TIMEOUT_MS)
            finishMissingTargetFetch(subId)
        }
    }

    private fun scheduleLiveMissingTargetSweep(deps: PlaceFeedDependencies, event: NostrEvent) {
        if (!_initialLoadComplete.value || activeSubscriptionId == null) return
        val refersElsewhere = event.kind == NostrKind.REACTION ||
            (event.kind == NostrKind.TEXT_NOTE && event.tags.any { it.firstOrNull() == "e" })
        if (!refersElsewhere) return
        if (liveMissingTargetSweepJob?.isActive == true) return
        val subId = activeSubscriptionId
        val relays = activeRelays
        liveMissingTargetSweepJob = scope.launch {
            delay(LIVE_MISSING_TARGET_SWEEP_DELAY_MS)
            if (activeSubscriptionId == subId) requestMissingTargets(deps, relays, isLiveSweep = true)
        }
    }

    private fun scheduleDeletionWatch(deps: PlaceFeedDependencies) {
        if (!_initialLoadComplete.value || activeSubscriptionId == null) return
        if (deletionWatchJob?.isActive == true) return
        val subId = activeSubscriptionId
        deletionWatchJob = scope.launch {
            delay(DELETION_WATCH_DELAY_MS)
            if (activeSubscriptionId == subId) refreshDeletionWatch(deps)
        }
    }

    private fun refreshDeletionWatch(deps: PlaceFeedDependencies) {
        val inbound = inboundChannel ?: return
        val center = _target.value?.geohash ?: return
        val ids = session.nextDeletionWatchIds() ?: return
        if (ids.isEmpty()) return

        val subId = newSubscriptionId()
        auxSubscriptionIds.add(subId)
        try {
            subscribeInto(
                deps, inbound, center, activeRelays, activeLiveLocationToken, subId,
                NostrFilter.placeFeedDeletionsFor(ids)
            )
        } catch (e: Exception) {
            auxSubscriptionIds.remove(subId)
            deps.logWarn("Failed to watch Place Feed deletions: ${e.message}")
            return
        }
        deletionWatchSubscriptionId?.let { previous ->
            auxSubscriptionIds.remove(previous)
            runCatching { deps.unsubscribe(previous) }
        }
        deletionWatchSubscriptionId = subId
        session.commitDeletionWatchIds(ids)
    }

    private fun noteMissingTargetArrived(subId: String, eventId: String) {
        if (session.noteMissingTargetArrived(subId, eventId)) {
            finishMissingTargetFetch(subId)
        }
    }

    private fun finishMissingTargetFetch(subId: String) {
        session.closeMissingTargetSub(subId)
        missingTargetTimeouts.remove(subId)?.cancel()
        if (auxSubscriptionIds.remove(subId)) {
            runCatching { dependencies?.unsubscribe?.invoke(subId) }
        }
    }

    private fun startInboundConsumer(deps: PlaceFeedDependencies): Channel<Inbound> {
        stopInboundConsumer()
        val channel = Channel<Inbound>(Channel.UNLIMITED)
        inboundChannel = channel
        inboundJob = scope.launch {
            for (item in channel) {
                if (!isLiveSubscription(item.subId)) continue
                when (item) {
                    is Inbound.Event -> {
                        val valid = withContext(deps.verifyDispatcher) {
                            runCatching { deps.verifySignature(item.event) }.getOrDefault(false)
                        }
                        if (!valid) {
                            deps.logWarn("Rejected Place Feed event with invalid signature")
                            continue
                        }
                        if (isLiveSubscription(item.subId)) {
                            val isLiveMissingTarget = session.isLiveMissingTargetSub(item.subId)
                            ingestVerifiedEvent(
                                item.event,
                                fromRelay = true,
                                allowHistoricalGatewayForward = isLiveMissingTarget
                            )
                            noteMissingTargetArrived(item.subId, item.event.id)
                            scheduleLiveMissingTargetSweep(deps, item.event)
                            if (item.event.kind != NostrKind.DELETION) scheduleDeletionWatch(deps)
                        }
                    }
                    is Inbound.Eose -> when (item.subId) {
                        activeSubscriptionId -> {
                            handleEose(deps, item.relays)
                            requestMissingTargets(deps, item.relays)
                            scheduleDeletionWatch(deps)
                        }
                        engagementSubscriptionId -> requestMissingTargets(deps, item.relays)
                        else -> Unit
                    }
                }
            }
        }
        return channel
    }

    private fun stopInboundConsumer() {
        inboundChannel?.close()
        inboundChannel = null
        inboundJob?.cancel()
        inboundJob = null
    }

    /** Records our persona for [cell]; it is the displayed persona only for the center cell. */
    private fun rememberOwnCellPubkey(pubkeyHex: String, cell: String, centerGeohash: String) {
        val lower = pubkeyHex.lowercase()
        session.rememberOwnCellPubkey(lower, cell)
        if (_ownCellPubkeys.value[lower] != cell) {
            _ownCellPubkeys.value = _ownCellPubkeys.value + (lower to cell)
        }
        if (cell == centerGeohash) _ownPlacePubkey.value = lower
    }

    private suspend fun publishToCell(
        deps: PlaceFeedDependencies,
        event: NostrEvent,
        relays: List<String>,
        token: Long?,
        cell: String,
        centerGeohash: String
    ): Boolean {
        val hasRelays = relays.isNotEmpty()
        if (hasRelays) {
            if (cell != centerGeohash) {
                runCatching { deps.connectRelaysForCell(cell, token) }
                    .onFailure { deps.logWarn("Failed to connect Place Feed cell relays: ${it.message}") }
            }
            deps.sendEvent(event, relays, token)
        }
        val relayConnected = hasRelays && deps.anyRelayConnected(relays)
        if (!relayConnected) {
            val uplinked = if (token == null || deps.acceptsLiveLocationToken(token)) {
                runCatching { deps.uplinkViaMesh(event, cell, token) }
                    .onFailure { deps.logWarn("Failed to uplink Place Feed event via mesh gateway: ${it.message}") }
                    .getOrDefault(false)
            } else {
                false
            }
            return hasRelays || uplinked
        }
        if (token == null || deps.acceptsLiveLocationToken(token)) {
            val forwards = session.planLocalGatewayForwards(event.toCoreEvent(), cell, deps.nowSeconds())
            for (fwd in forwards) {
                if (token == null || deps.acceptsLiveLocationToken(token)) {
                    runCatching { deps.onRelayEventForGateway(fwd.event.toAndroidEvent(), fwd.geohash, token) }
                        .onFailure { deps.logWarn("Failed to forward Place Feed event to gateway: ${it.message}") }
                }
            }
        }
        return true
    }

    private fun relaysForTarget(
        deps: PlaceFeedDependencies,
        centerGeohash: String,
        targetGeohash: String
    ): List<String> {
        val center = runCatching { deps.relayLookup(centerGeohash, GEO_RELAY_COUNT) }.getOrDefault(emptyList())
        if (targetGeohash == centerGeohash) return center
        val target = runCatching { deps.relayLookup(targetGeohash, GEO_RELAY_COUNT) }.getOrDefault(emptyList())
        return (target + center).distinct()
    }

    private fun launchTracked(block: suspend CoroutineScope.() -> Unit): Job {
        val job = scope.launch(block = block)
        inFlightJobs.add(job)
        job.invokeOnCompletion { scope.launch { inFlightJobs.remove(job) } }
        return job
    }

    private fun handleEose(deps: PlaceFeedDependencies, relays: List<String>) {
        initialLoadFallbackJob?.cancel()
        initialLoadFallbackJob = null
        val nextState = session.onPrimaryEose(deps.anyRelayConnected(relays)).toAndroidState()
        // Everything received so far must be on screen by the time loading is reported as done.
        syncTimelineFromSession()
        if (nextState == PlaceFeedState.CONNECTING) {
            scheduleConnectivityRetry(deps, relays)
        }
    }

    private fun scheduleConnectivityRetry(deps: PlaceFeedDependencies, relays: List<String>) {
        connectivityRetryJob?.cancel()
        connectivityRetryJob = scope.launch {
            while (_state.value == PlaceFeedState.CONNECTING) {
                delay(CONNECTIVITY_RETRY_MS)
                if (_state.value != PlaceFeedState.CONNECTING) break
                if (deps.anyRelayConnected(relays)) {
                    refresh()
                    break
                }
            }
        }
    }

    private fun resolveOwnIdentities(deps: PlaceFeedDependencies, geohash: String) {
        scope.launch {
            val cells = placeFeedComputeCells(geohash, includeNeighbors = true)
            val (cellPubs, publicPub) = withContext(deps.ioDispatcher) {
                val byPubkey = LinkedHashMap<String, String>()
                for (cell in cells) {
                    runCatching { deps.deriveIdentity(cell).publicKeyHex.lowercase() }
                        .getOrNull()?.let { byPubkey.putIfAbsent(it, cell) }
                }
                val pub = runCatching { deps.publicIdentity()?.publicKeyHex?.lowercase() }.getOrNull()
                byPubkey to pub
            }
            if (_target.value?.geohash == geohash) {
                _ownPlacePubkey.value = cellPubs.entries.firstOrNull()?.takeIf { it.value == geohash }?.key
                _ownCellPubkeys.value = cellPubs
                _ownPublicPubkey.value = publicPub
                session.setOwnIdentities(
                    centerGeohash = geohash,
                    cellPubkeys = cellPubs.entries.map { PlaceFeedCellPubkeyEntry(it.key, it.value) },
                    publicPubkey = publicPub
                )
                syncTimelineFromSession()
            }
        }
    }

    private fun armExpiryPruneTimerIfNeeded() {
        if (expiryPruneJob?.isActive == true) return
        expiryPruneJob = scope.launch {
            while (true) {
                delay(EXPIRY_PRUNE_INTERVAL_MS)
                pruneExpiredPosts()
                if (!session.hasAnyExpiringPost()) break
            }
        }
    }

    private fun disarmExpiryPruneTimerIfNotNeeded() {
        if (!session.hasAnyExpiringPost()) {
            expiryPruneJob?.cancel()
            expiryPruneJob = null
        }
    }

    private fun cancelSubscriptionOnly() {
        initialLoadFallbackJob?.cancel()
        initialLoadFallbackJob = null
        connectivityRetryJob?.cancel()
        connectivityRetryJob = null
        stopInboundConsumer()
        activeSubscriptionId?.let { subId ->
            runCatching { dependencies?.unsubscribe?.invoke(subId) }
            activeSubscriptionId = null
        }
        for (subId in auxSubscriptionIds) {
            session.closeMissingTargetSub(subId)
            runCatching { dependencies?.unsubscribe?.invoke(subId) }
        }
        auxSubscriptionIds.clear()
        engagementSubscriptionId = null
        liveMissingTargetSweepJob?.cancel()
        liveMissingTargetSweepJob = null
        deletionWatchJob?.cancel()
        deletionWatchJob = null
        deletionWatchSubscriptionId = null
        missingTargetTimeouts.values.forEach { it.cancel() }
        missingTargetTimeouts.clear()
    }

    private fun stopAndClearTarget() {
        sessionGeneration++
        cancelMining()
        _isSending.value = false
        isPlaceOpen = false
        gatewaySessionSnapshot = GatewaySessionSnapshot()
        cancelSubscriptionOnly()
        activeLiveLocationToken = null
        activeRelays = emptyList()
        validGeohashes = emptySet()
        subscribedGeohashList = emptyList()
        _target.value = null
        expiryPruneJob?.cancel()
        expiryPruneJob = null
        session.clearTimelineData()
        session.setState(PlaceFeedSessionStateFfi.IDLE)
        syncTimelineFromSession()
        _error.value = null
    }

    private fun setState(state: PlaceFeedSessionStateFfi) {
        session.setState(state)
        timelineVersion++
        _state.value = state.toAndroidState()
    }

    /**
     * Ends the initial load when no subscription could be opened. The session must know too, or
     * the next timeline sync would show the feed as loading again.
     */
    private fun finishLoadingWithoutRelays(state: PlaceFeedSessionStateFfi) {
        session.onPrimaryEose(false)
        setState(state)
        _initialLoadComplete.value = session.initialLoadComplete()
    }

    private data class Timeline(
        val posts: List<PlaceFeedPost>,
        val repliesByRootId: Map<String, List<PlaceFeedPost>>,
        val reactionsByPostId: Map<String, List<PlaceFeedReaction>>,
        val state: PlaceFeedState,
        val initialLoadComplete: Boolean
    )

    /** Copies the whole session; safe to call off the main thread. */
    private fun buildTimeline(): Timeline {
        val snap = session.snapshot()
        return Timeline(
            posts = snap.posts.map { it.toAndroidPost() },
            repliesByRootId = snap.repliesByRootId.mapValues { (_, list) -> list.map { it.toAndroidPost() } },
            reactionsByPostId = snap.reactionsByPostId.mapValues { (_, list) ->
                list.map {
                    PlaceFeedReaction(
                        emoji = it.emoji,
                        count = it.count.toInt(),
                        includesCurrentUser = it.includesOwn
                    )
                }
            },
            state = snap.state.toAndroidState(),
            initialLoadComplete = snap.initialLoadComplete
        )
    }

    private fun publish(timeline: Timeline) {
        timelineVersion++
        _posts.value = timeline.posts
        _repliesByRootId.value = timeline.repliesByRootId
        _reactionsByPostId.value = timeline.reactionsByPostId
        _state.value = timeline.state
        _initialLoadComplete.value = timeline.initialLoadComplete
    }

    /** Publishes the session at once. For the user's own actions and place changes. */
    private fun syncTimelineFromSession() = publish(buildTimeline())

    /**
     * Publishes inbound events: the first at once, then at most one update per
     * [PlaceFeedDependencies.timelineUpdateIntervalMs]. Opening a busy place delivers hundreds of
     * events, and every update rebuilds the whole feed.
     */
    private fun scheduleTimelineSync() {
        val deps = dependencies ?: return
        timelineDirty = true
        if (timelineJob?.isActive == true) return
        timelineJob = scope.launch {
            while (timelineDirty) {
                timelineDirty = false
                val version = timelineVersion
                val timeline = withContext(deps.timelineDispatcher) { buildTimeline() }
                // Something newer was published meanwhile, so this copy may be out of date.
                if (version == timelineVersion) publish(timeline) else timelineDirty = true
                delay(deps.timelineUpdateIntervalMs)
            }
        }
    }

    private fun PlaceFeedPostFfi.toAndroidPost(): PlaceFeedPost = PlaceFeedPost(
        id = id,
        pubkey = pubkey,
        content = content,
        createdAtSeconds = createdAtSecs,
        nickname = nickname,
        geohash = geohash,
        expiresAtSeconds = expiresAtSecs,
        isUrgent = isUrgent,
        rootEventId = rootEventId,
        replyToEventId = replyToEventId,
        powDifficulty = powDifficulty.toInt(),
        isTeleported = isTeleported,
        attachments = attachments.map {
            NostrProtocol.MediaAttachment(
                url = it.url,
                mimeType = it.mimeType,
                sha256Hex = it.sha256Hex,
                sizeBytes = it.sizeBytes?.toInt(),
                dimensions = it.dimensions
            )
        }
    )

    private fun PlaceFeedSessionStateFfi.toAndroidState(): PlaceFeedState = when (this) {
        PlaceFeedSessionStateFfi.IDLE -> PlaceFeedState.IDLE
        PlaceFeedSessionStateFfi.NO_RELAYS -> PlaceFeedState.NO_RELAYS
        PlaceFeedSessionStateFfi.CONNECTING -> PlaceFeedState.CONNECTING
        PlaceFeedSessionStateFfi.LOADING -> PlaceFeedState.LOADING
        PlaceFeedSessionStateFfi.READY -> PlaceFeedState.READY
    }
}
