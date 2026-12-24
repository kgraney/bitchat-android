package com.bitchat.android.bridge

import com.bitchat.android.geohash.Geohash
import com.bitchat.android.mesh.BridgeOutboundPolicy
import com.bitchat.android.model.NostrCarrierPacket
import com.bitchat.android.nostr.NostrEvent
import com.bitchat.android.nostr.NostrIdentity
import com.bitchat.android.nostr.NostrProtocol
import com.bitchat.core.BridgeCarrierOutcome
import com.bitchat.core.BridgeClassifiedEvent
import com.bitchat.core.BridgeRendezvousAdmission
import com.bitchat.core.BridgeRendezvousPreflight
import com.bitchat.core.BridgeSession as CoreBridgeSession
import com.bitchat.core.InboundBridgeMessage as CoreInboundBridgeMessage
import com.bitchat.core.PendingDownlinkItem as CorePendingDownlinkItem
import com.bitchat.core.bridgeClassifyEvent
import com.bitchat.core.carrierIsEventFresh

/**
 * Pure, testable policy engine for Mesh Bridge mode (`TO_BRIDGE=0x03`, `FROM_BRIDGE=0x04`,
 * capability bit 7, announce TLV `0x06`), backed by the shared Rust [CoreBridgeSession] state
 * machine in `bitchat-core` (unifying carrier relay state, Radio-Wins timeline tracking,
 * verified-first Schnorr admission, and participant roster tracking).
 *
 * Matches iOS `BridgeService` invariants:
 * - Nothing leaves the radio unless the author opted in and did not toggle `nearbyOnly`.
 * - Send-time [BridgeOutboundPolicy] snapshots prevent later opt-in from authorizing earlier
 *   radio-only messages, while later opt-out still blocks publication.
 * - Passive `FROM_BRIDGE` reception is always active (leaks nothing, keeps nearby phones in sync).
 * - Bridged timeline rows are keyed by authenticated Nostr event ID; `m` tags are treated strictly
 *   as untrusted radio-copy hints. When an authenticated radio copy arrives, the radio row wins
 *   and any earlier bridged alias is removed.
 * - All rate-limit and dedup structures are bounded.
 */
internal class BridgeEngine(
    private val deps: Dependencies,
    private val nowMs: () -> Long = System::currentTimeMillis,
    private val scheduleTimer: (delayMs: Long, action: () -> Unit) -> Unit = { _, _ -> },
    private val jitterDelayMs: () -> Long = { kotlin.random.Random.nextLong(200L, 1_501L) }
) {
    interface Dependencies {
        /** Publishes a signed rendezvous event to the cell's geo relays. Must never fall back to default relays. */
        fun publishToCellRelays(
            event: NostrEvent,
            cell: String,
            liveLocationToken: Long?,
            isLocalOutbound: Boolean = false
        ): Boolean
        /** Opens/replaces the rendezvous subscription for [cells] (`#r` filter). Returns true when relays existed. */
        fun openRendezvousSubscription(cells: Set<String>, liveLocationToken: Long?): Boolean
        fun closeRendezvousSubscription()
        fun isRelaysConnected(): Boolean
        /** Own device's precision-6 location cell plus its live-location token (null if unavailable/revoked). */
        fun ownLocationCell(): Pair<String, Long?>?
        fun requestLocationFix()
        /** Precision-6 cell advertised by a reachable bridge peer in TLV 0x06. */
        fun meshAdvertisedCell(): String?
        fun availableBridgePeers(): List<String>
        fun sendCarrierToPeer(payload: ByteArray, peerId: String): Boolean
        fun broadcastCarrierToMesh(payload: ByteArray)
        fun injectInboundBridgeMessage(message: InboundBridgeMessage): Boolean
        fun removeInjectedBridgeMessage(eventId: String)
        fun isInjectedBridgeMessagePresent(eventId: String): Boolean
        fun isRadioMessagePresent(stableMessageId: String): Boolean
        fun isSenderBlocked(pubkeyHex: String): Boolean = false
        fun deriveBridgeIdentity(cell: String): NostrIdentity?
        fun onStateChanged(state: BridgeUiState)
        fun onActiveCellChanged(
            cell: String?,
            liveLocationToken: Long? = null,
            announce: Boolean = true
        )
        /**
         * Live atomic outbound policy snapshot from the runtime, checked synchronously alongside
         * the engine's serial state so opt-out / Nearby-only toggles block queued sends immediately.
         */
        fun liveOutboundPolicy(): BridgeOutboundPolicy? = null
        fun runWithLiveLocationConsent(
            liveLocationToken: Long?,
            action: () -> Boolean
        ): Boolean = action()
    }

    private sealed interface ClassifiedEvent {
        data object Presence : ClassifiedEvent
        data class Message(val inbound: InboundBridgeMessage) : ClassifiedEvent
    }

    private val session = CoreBridgeSession()
    private var downlinkDrainScheduled = false
    private var downlinkDrainGeneration = 0L
    private var participantPruneScheduled = false
    private var participantPruneGeneration = 0L

    val isEnabled: Boolean get() = session.isEnabled()
    val nearbyOnly: Boolean get() = session.isNearbyOnly()

    var activeCell: String? = null
        private set
    private var activeCellLiveToken: Long? = null
    private var subscribedCells: Set<String> = emptySet()
    private var lastPresenceAtMs: Long = Long.MIN_VALUE

    val uplinksSent: Long get() = session.counters().uplinksSent.toLong()
    val uplinksAccepted: Long get() = session.counters().uplinksAccepted.toLong()
    val downlinksSent: Long get() = session.counters().downlinksSent.toLong()
    val downlinksReceived: Long get() = session.counters().downlinksReceived.toLong()
    val rendezvousInjected: Long get() = session.counters().rendezvousInjected.toLong()

    fun currentOutboundPolicy(): BridgeOutboundPolicy {
        val enginePolicy = BridgeOutboundPolicy.capture(enabled = isEnabled, nearbyOnly = nearbyOnly)
        val livePolicy = deps.liveOutboundPolicy() ?: enginePolicy
        return if (enginePolicy.permitsPublication(livePolicy)) {
            BridgeOutboundPolicy.ALLOWED
        } else {
            BridgeOutboundPolicy.DENIED
        }
    }

    fun uiState(): BridgeUiState = BridgeUiState(
        enabled = isEnabled,
        activeCell = activeCell,
        nearbyOnly = nearbyOnly,
        participants = session.sortedParticipants().map {
            BridgedParticipant(it.pubkey, it.nickname, it.lastSeenMs.toLong())
        }
    )

    fun setEnabled(enabled: Boolean) {
        if (enabled == isEnabled) return
        session.setEnabled(enabled)
        if (!enabled) {
            closeRendezvous()
            resetDownlinkDrainTimer()
            participantPruneScheduled = false
            participantPruneGeneration++
            val hadCell = activeCell != null
            activeCell = null
            activeCellLiveToken = null
            if (hadCell) deps.onActiveCellChanged(null, null)
            emitState()
            return
        }
        emitState()
        refreshRendezvous(forceResubscribe = true)
    }

    fun setNearbyOnly(enabled: Boolean) {
        if (nearbyOnly == enabled) return
        session.setNearbyOnly(enabled)
        emitState()
    }

    /**
     * Recomputes the active precision-6 rendezvous cell and opens/replaces/closes the relay
     * subscription. Call on enable, location updates, relay connect, relay-directory refresh,
     * and verified bridge-peer announcements.
     */
    fun refreshRendezvous(forceResubscribe: Boolean = false) {
        if (!isEnabled) return
        val resolved = resolveCell()
        if (resolved == null) {
            deps.requestLocationFix()
            if (activeCell != null) {
                closeRendezvous()
                activeCell = null
                activeCellLiveToken = null
                deps.onActiveCellChanged(null, null)
                emitState()
            }
            return
        }

        val (cell, liveToken) = resolved
        val cellChanged = cell != activeCell
        val tokenChanged = liveToken != activeCellLiveToken
        if (cellChanged) {
            closeRendezvous()
            activeCell = cell
            activeCellLiveToken = liveToken
            deps.onActiveCellChanged(cell, liveToken)
            emitState()
        } else if (tokenChanged) {
            activeCellLiveToken = liveToken
            deps.onActiveCellChanged(cell, liveToken, announce = false)
        }

        val cells = linkedSetOf(cell).apply { addAll(Geohash.neighborsSamePrecision(cell)) }
        if (cellChanged || tokenChanged || forceResubscribe || cells != subscribedCells) {
            val opened = deps.openRendezvousSubscription(cells, liveToken)
            if (opened) {
                subscribedCells = cells
                publishPresence()
            } else {
                // Keep subscribedCells empty so a subsequent relay-directory refresh retries.
                subscribedCells = emptySet()
            }
        }
    }

    /**
     * Immediately tears down any live-location-derived cell/subscription when the user revokes
     * location access, falling back only to a peer-advertised cell if one is available.
     */
    fun onLiveLocationRevoked() {
        if (activeCellLiveToken == null) return
        closeRendezvous()
        session.clearPendingDownlinks()
        resetDownlinkDrainTimer()
        activeCell = null
        activeCellLiveToken = null
        deps.onActiveCellChanged(null, null)
        emitState()
        if (isEnabled) {
            refreshRendezvous(forceResubscribe = true)
        }
    }

    /** Periodic maintenance tick (every 4 minutes while enabled). */
    fun onMaintenanceTick() {
        pruneParticipants()
        if (!isEnabled) return
        if (activeCell == null) {
            refreshRendezvous()
        } else {
            deps.requestLocationFix()
            if (subscribedCells.isEmpty()) {
                refreshRendezvous(forceResubscribe = true)
            } else {
                publishPresence()
            }
        }
    }

    fun onRelayDirectoryRefreshed() {
        if (!isEnabled) return
        refreshRendezvous(forceResubscribe = true)
        flushQueuedUplinks()
    }

    fun onRelaysConnected() {
        if (!isEnabled) return
        refreshRendezvous(forceResubscribe = true)
        flushQueuedUplinks()
        publishPresence()
    }

    /**
     * Composes and ships the bridged rendezvous copy of an outgoing public `#mesh` message.
     * Requires both [policyAtSend] and current policy to allow publication.
     */
    fun bridgeOutgoing(
        content: String,
        senderPeerId: String,
        timestampMs: Long,
        nickname: String?,
        policyAtSend: BridgeOutboundPolicy
    ): Boolean {
        if (!policyAtSend.permitsPublication(currentOutboundPolicy())) return false
        val (cell, cellLiveToken) = activeCell?.let { it to activeCellLiveToken }
            ?: resolveCell()
            ?: return false
        if (content.isBlank() || content.toByteArray(Charsets.UTF_8).size > MAX_CONTENT_BYTES) {
            return false
        }
        val identity = deps.deriveBridgeIdentity(cell) ?: return false
        val event = NostrProtocol.createBridgeMeshEvent(
            content = content,
            cell = cell,
            senderIdentity = identity,
            nickname = nickname,
            meshSenderId = senderPeerId,
            meshTimestampMs = timestampMs,
            createdAtSeconds = (nowMs() / 1000L).toInt()
        )
        // Re-check policy right before I/O in case the user disabled bridging or chose Nearby only.
        if (!policyAtSend.permitsPublication(currentOutboundPolicy())) return false

        if (deps.isRelaysConnected() &&
            deps.publishToCellRelays(event, cell, cellLiveToken, isLocalOutbound = true)
        ) {
            session.markPublished(event.id)
            session.markInjectedEvent(event.id) // Our own timeline already holds this message.
            return true
        }
        // Re-check policy before mesh bridge handoff as well.
        if (!policyAtSend.permitsPublication(currentOutboundPolicy())) return false
        val bridgePeer = deps.availableBridgePeers().firstOrNull() ?: return false
        val carrier = NostrCarrierPacket.fromNostrEvent(
            NostrCarrierPacket.Direction.TO_BRIDGE,
            cell,
            event
        ) ?: return false
        val encoded = carrier.encode()
        val sent = deps.runWithLiveLocationConsent(cellLiveToken) {
            if (!policyAtSend.permitsPublication(currentOutboundPolicy())) {
                false
            } else {
                deps.sendCarrierToPeer(encoded, bridgePeer)
            }
        }
        if (!sent) return false
        session.markUplinkSent(event.id)
        return true
    }

    /** Publishes a kind-20001 presence heartbeat (throttled to at most once every 30 s). */
    fun publishPresence() {
        if (!isEnabled || !deps.isRelaysConnected()) return
        val cell = activeCell ?: return
        val now = nowMs()
        if (lastPresenceAtMs != Long.MIN_VALUE && now - lastPresenceAtMs < PRESENCE_THROTTLE_MS) {
            return
        }
        val identity = deps.deriveBridgeIdentity(cell) ?: return
        val event = NostrProtocol.createBridgePresenceEvent(
            cell = cell,
            senderIdentity = identity,
            createdAtSeconds = (now / 1000L).toInt()
        )
        if (deps.publishToCellRelays(event, cell, activeCellLiveToken)) {
            lastPresenceAtMs = now
            session.markPublished(event.id)
        }
    }

    /** Entry point for events arriving on the `#r` rendezvous relay subscription. */
    fun handleRendezvousEvent(event: NostrEvent) {
        if (!isEnabled) return
        val now = nowMsU64()
        val preflight = session.verifyRendezvousEvent(
            event = event.toCoreEvent(),
            subscribedCells = subscribedCells.toList(),
            nowMs = now,
            alreadyVerified = false
        )
        if (preflight !is BridgeRendezvousPreflight.Verified) return

        val isOwn = isOwnRendezvousEvent(event.pubkey, preflight.cell)
        val isBlocked = !isOwn && deps.isSenderBlocked(event.pubkey)
        when (
            val admission = session.admitVerifiedRendezvousEvent(
                eventId = event.id,
                pubkey = event.pubkey,
                cell = preflight.cell,
                classified = preflight.classified,
                isOwnEvent = isOwn,
                isSenderBlocked = isBlocked,
                nowMs = now
            )
        ) {
            BridgeRendezvousAdmission.Rejected,
            is BridgeRendezvousAdmission.OwnEvent -> return
            is BridgeRendezvousAdmission.Presence -> {
                recordParticipant(admission.pubkey, nickname = null)
            }
            is BridgeRendezvousAdmission.Message -> {
                val message = admission.message.toInbound()
                val localRadio = admission.radioAlreadyObserved ||
                    message.radioMessageIdHint?.let(::radioCopyAlreadyPresent) == true
                if (!localRadio && inject(message)) {
                    session.incrementRendezvousInjected()
                    recordParticipant(event.pubkey, message.participantNickname)
                }
                if (!localRadio) {
                    enqueueJitteredDownlink(admission.cell, event, message.radioMessageIdHint)
                }
            }
        }
    }

    /**
     * Called only after a public broadcast radio packet's Ed25519 signature has authenticated.
     * Removes any earlier bridged rows claiming the same hint and cancels matching pending
     * downlinks waiting inside the multi-gateway jitter window.
     */
    fun onAuthenticatedRadioMessage(stableMessageId: String) {
        if (stableMessageId.isBlank()) return
        val matchingEventIds = session.onAuthenticatedRadioMessage(stableMessageId)
        for (eventId in matchingEventIds) {
            deps.removeInjectedBridgeMessage(eventId)
        }
    }

    /** Handles incoming `NOSTR_CARRIER` packets for bridge directions; fails closed before Schnorr verification. */
    fun handleMeshCarrier(
        carrier: NostrCarrierPacket,
        fromPeerId: String,
        directedToUs: Boolean
    ): Boolean {
        val blockedSender = carrier.toNostrEvent()?.pubkey?.let(deps::isSenderBlocked) ?: false
        return when (
            val outcome = session.admitMeshCarrierBytes(
                carrierBytes = carrier.encode(),
                fromPeerId = fromPeerId,
                directedToUs = directedToUs,
                relaysConnected = deps.isRelaysConnected(),
                senderIsBlocked = blockedSender,
                nowMs = nowMsU64()
            )
        ) {
            BridgeCarrierOutcome.Rejected -> false
            is BridgeCarrierOutcome.AcceptedUplink -> {
                if (outcome.shouldPublishNow) {
                    val event = NostrEvent.fromJsonString(outcome.eventJson)
                        ?: carrier.toNostrEvent()
                        ?: return false
                    // Peer-deposited events belong to the depositor's cell, not our live GPS token.
                    val published = deps.publishToCellRelays(event, outcome.cell, liveLocationToken = null)
                    session.recordUplinkPublishResult(
                        depositor = fromPeerId,
                        scope = outcome.cell,
                        eventId = event.id,
                        createdAtSecs = event.createdAt.toLong(),
                        eventJson = outcome.eventJson,
                        published = published
                    )
                }
                true
            }
            is BridgeCarrierOutcome.DeliverDownlink -> {
                if (!outcome.shouldInjectMessage) return true
                val msg = (outcome.classified as? BridgeClassifiedEvent.Message)?.message ?: return true
                if (isOwnRendezvousEvent(msg.senderPubkey, outcome.cell)) {
                    session.markPublished(outcome.eventId)
                    return true
                }
                if (deps.isSenderBlocked(msg.senderPubkey)) return true
                session.incrementDownlinksReceived()
                val inbound = msg.toInbound()
                if (inject(inbound)) {
                    recordParticipant(msg.senderPubkey, inbound.participantNickname)
                }
                true
            }
        }
    }

    /**
     * Verifies a directed `TO_BRIDGE` carrier addressed to another bridge peer before relaying.
     *
     * Deliberately NOT gated on [isEnabled]: relay phones with Mesh Bridge off still forward valid
     * uplinks toward a reachable bridge while failing closed on malformed framing, non-canonical
     * precision-6 cells, unsupported kinds, mismatched `#r` tags, stale timestamps, or invalid
     * Schnorr signatures without depositing, publishing, or injecting locally.
     */
    fun verifyDirectedCarrierForRelay(carrier: NostrCarrierPacket): Boolean =
        session.verifyDirectedCarrierBytesForRelay(carrier.encode(), nowMsU64())

    fun flushQueuedUplinks() {
        if (!isEnabled || !deps.isRelaysConnected()) return
        val snapshot = session.drainQueuedUplinks(nowMsU64())
        for (raw in snapshot) {
            if (!carrierIsEventFresh(raw.createdAtSecs, nowMsU64(), MAX_EVENT_AGE_MS.toULong())) continue
            val event = NostrEvent.fromJsonString(raw.eventJson) ?: continue
            val published = deps.publishToCellRelays(event, raw.scope, liveLocationToken = null)
            session.recordUplinkPublishResult(
                depositor = raw.depositor,
                scope = raw.scope,
                eventId = raw.eventId,
                createdAtSecs = raw.createdAtSecs,
                eventJson = raw.eventJson,
                published = published
            )
        }
    }

    /** Immediately removes a newly blocked sender from the active bridged participant roster. */
    fun onSenderBlocked(pubkeyHex: String) {
        if (session.removeParticipant(pubkeyHex)) {
            emitState()
        }
    }

    fun wipe() {
        closeRendezvous()
        val hadCell = activeCell != null
        activeCell = null
        activeCellLiveToken = null
        lastPresenceAtMs = Long.MIN_VALUE
        session.wipe()
        resetDownlinkDrainTimer()
        participantPruneScheduled = false
        participantPruneGeneration++
        if (hadCell) deps.onActiveCellChanged(null, null)
        emitState()
    }

    internal val queuedUplinkCount: Int get() = session.queuedUplinkCount().toInt()
    internal val pendingDownlinkCount: Int get() = session.pendingDownlinkCount().toInt()
    internal val activeSubscribedCells: Set<String> get() = subscribedCells

    private fun enqueueJitteredDownlink(
        cell: String,
        event: NostrEvent,
        radioMessageIdHint: String?
    ) {
        val queued = session.enqueueDownlink(
            CorePendingDownlinkItem(
                scope = cell,
                eventId = event.id,
                createdAtSecs = event.createdAt.toLong(),
                eventJson = event.toJsonString(),
                allowPublishedEvent = false,
                liveLocationToken = null,
                radioMessageIdHint = radioMessageIdHint
            )
        )
        if (queued) {
            scheduleDownlinkDrainIfNeeded(useJitter = true)
        }
    }

    private fun drainPendingDownlinks() {
        val batch = session.drainDueDownlinks(nowMsU64())
        for (raw in batch.ready) {
            if (!carrierIsEventFresh(raw.createdAtSecs, nowMsU64(), MAX_EVENT_AGE_MS.toULong())) continue
            val event = NostrEvent.fromJsonString(raw.eventJson) ?: continue
            if (shouldSuppressDownlinkAtSend(raw.scope, event)) continue
            if (emitDownlinkBroadcast(raw.scope, event)) {
                session.markDownlinkEmitted(event.id, nowMsU64())
            }
        }
        scheduleDownlinkDrainIfNeeded(useJitter = false)
    }

    private fun scheduleDownlinkDrainIfNeeded(useJitter: Boolean) {
        if (session.pendingDownlinkCount() == 0u || downlinkDrainScheduled) return
        val delayMs = if (useJitter) {
            jitterDelayMs().coerceAtLeast(1L)
        } else {
            session.nextDownlinkDrainDelayMs(nowMsU64())?.toLong() ?: return
        }
        downlinkDrainScheduled = true
        val gen = ++downlinkDrainGeneration
        scheduleTimer(delayMs) {
            if (gen != downlinkDrainGeneration) return@scheduleTimer
            downlinkDrainScheduled = false
            drainPendingDownlinks()
        }
    }

    private fun resetDownlinkDrainTimer() {
        downlinkDrainScheduled = false
        downlinkDrainGeneration++
    }

    private fun shouldSuppressDownlinkAtSend(scope: String, event: NostrEvent): Boolean {
        if (!isEnabled || scope !in subscribedCells) return true
        val classified = classify(event, scope) as? ClassifiedEvent.Message
            ?: return true
        return classified.inbound.radioMessageIdHint?.let(::radioCopyAlreadyPresent) == true
    }

    private fun emitDownlinkBroadcast(scope: String, event: NostrEvent): Boolean {
        if (!isEnabled || scope !in subscribedCells) return false
        val carrier = NostrCarrierPacket.fromNostrEvent(
            NostrCarrierPacket.Direction.FROM_BRIDGE,
            scope,
            event
        ) ?: return false
        val encoded = carrier.encode()
        return deps.runWithLiveLocationConsent(activeCellLiveToken) {
            if (!isEnabled || scope !in subscribedCells) {
                false
            } else {
                deps.broadcastCarrierToMesh(encoded)
                true
            }
        }
    }

    private fun inject(message: InboundBridgeMessage): Boolean {
        if (!session.markInjectedEvent(message.messageID)) return false
        if (message.radioMessageIdHint?.let(::radioCopyAlreadyPresent) == true) return false
        if (!deps.injectInboundBridgeMessage(message)) return false
        message.radioMessageIdHint?.let { recordRadioAlias(message.messageID, it) }
        return true
    }

    private fun radioCopyAlreadyPresent(stableMessageId: String): Boolean =
        session.hasObservedRadioMessage(stableMessageId) ||
            deps.isRadioMessagePresent(stableMessageId)

    private fun recordRadioAlias(eventId: String, radioMessageId: String) {
        val candidates = session.recordRadioAlias(eventId, radioMessageId)
        if (candidates.isEmpty()) return
        var overflow = candidates.size - MAX_TRACKED_RADIO_ALIASES
        val dead = ArrayList<String>()
        for (candidateId in candidates) {
            if (overflow <= 0) break
            if (!deps.isInjectedBridgeMessagePresent(candidateId)) {
                dead.add(candidateId)
                overflow--
            }
        }
        if (dead.isNotEmpty()) {
            session.evictRadioAliases(dead)
        }
    }

    private fun resolveCell(): Pair<String, Long?>? {
        deps.ownLocationCell()?.let { (rawCell, token) ->
            GeohashValidation.canonicalBridgeCell(rawCell)?.let { return it to token }
        }
        GeohashValidation.canonicalBridgeCell(deps.meshAdvertisedCell())?.let {
            return it to null
        }
        return null
    }

    private fun closeRendezvous() {
        deps.closeRendezvousSubscription()
        subscribedCells = emptySet()
    }

    private fun classify(event: NostrEvent, cell: String): ClassifiedEvent? {
        if (event.kind < 0) return null
        return when (
            val res = bridgeClassifyEvent(
                eventId = event.id,
                pubkey = event.pubkey,
                kind = event.kind.toUInt(),
                createdAtSecs = event.createdAt.toLong(),
                content = event.content,
                tags = event.tags,
                cell = cell,
                nowMs = nowMsU64()
            )
        ) {
            BridgeClassifiedEvent.Invalid -> null
            BridgeClassifiedEvent.Presence -> ClassifiedEvent.Presence
            is BridgeClassifiedEvent.Message -> ClassifiedEvent.Message(res.message.toInbound())
        }
    }

    private fun CoreInboundBridgeMessage.toInbound(): InboundBridgeMessage = InboundBridgeMessage(
        messageID = messageId,
        radioMessageIdHint = radioMessageIdHint,
        senderNickname = senderNickname,
        participantNickname = participantNickname,
        senderPubkey = senderPubkey,
        content = content,
        timestampMs = timestampMs
    )

    private fun isOwnRendezvousEvent(pubkeyHex: String, cell: String): Boolean {
        if (cell != activeCell && cell !in subscribedCells) return false
        val own = deps.deriveBridgeIdentity(cell) ?: return false
        return own.publicKeyHex.equals(pubkeyHex, ignoreCase = true)
    }

    private fun recordParticipant(pubkey: String, nickname: String?) {
        session.recordParticipant(pubkey, nickname, nowMsU64())
        scheduleParticipantPruneIfNeeded()
        emitState()
    }

    private fun scheduleParticipantPruneIfNeeded() {
        if (participantPruneScheduled) return
        val delayMs = session.nextParticipantPruneDelayMs(nowMsU64())?.toLong()
            ?: return
        participantPruneScheduled = true
        val gen = ++participantPruneGeneration
        scheduleTimer(delayMs) {
            if (gen != participantPruneGeneration) return@scheduleTimer
            participantPruneScheduled = false
            pruneParticipants()
            scheduleParticipantPruneIfNeeded()
        }
    }

    private fun pruneParticipants() {
        if (session.pruneParticipants(nowMsU64())) emitState()
    }

    private fun emitState() {
        deps.onStateChanged(uiState())
    }

    private fun nowMsU64(): ULong = nowMs().coerceAtLeast(0L).toULong()

    private fun NostrEvent.tagValue(name: String): String? =
        tags.firstOrNull { it.size >= 2 && it[0] == name }?.get(1)

    companion object {
        const val MAX_EVENT_AGE_MS = 15L * 60 * 1000
        const val MAX_CONTENT_BYTES = 16_000
        const val MAX_TRACKED_IDS = 512
        const val MAX_TRACKED_RADIO_ALIASES = 1_000
        const val MAX_PARTICIPANTS = 128
        const val PARTICIPANT_FRESHNESS_MS = 10L * 60 * 1000
        const val PRESENCE_INTERVAL_MS = 4L * 60 * 1000
        const val PRESENCE_THROTTLE_MS = 30_000L
        const val INBOUND_EVENTS_PER_MINUTE = 600
        const val INBOUND_EVENTS_PER_MINUTE_PER_SIGNER = 120
    }
}
