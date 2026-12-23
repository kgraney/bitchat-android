package com.bitchat.android.bridge

import com.bitchat.android.geohash.Geohash
import com.bitchat.android.mesh.BridgeOutboundPolicy
import com.bitchat.android.model.NostrCarrierPacket
import com.bitchat.android.nostr.NostrEvent
import com.bitchat.android.nostr.NostrIdentity
import com.bitchat.android.nostr.NostrProtocol
import com.bitchat.core.BridgeClassifiedEvent
import com.bitchat.core.BridgeTimelineTracker as CoreBridgeTimelineTracker
import com.bitchat.core.bridgeClassifyEvent

/**
 * Pure, testable policy engine for Mesh Bridge mode (`TO_BRIDGE=0x03`, `FROM_BRIDGE=0x04`,
 * capability bit 7, announce TLV `0x06`).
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
    private val verifySignature: (NostrEvent) -> Boolean = { it.isValidSignature() },
    private val scheduleTimer: (delayMs: Long, action: () -> Unit) -> Unit = { _, _ -> },
    jitterDelayMs: () -> Long = { kotlin.random.Random.nextLong(200L, 1_501L) }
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

    private val relay = CarrierRelayEngine(
        config = CarrierRelayEngine.Config(
            maxQueuedUplinks = 20,
            maxQueuedUplinksPerDepositor = 5,
            uplinkEventsPerMinutePerDepositor = 10,
            downlinkEventsPerMinute = 20,
            maxPendingDownlinks = 30,
            maxEventAgeMs = MAX_EVENT_AGE_MS,
            maxTrackedEventIds = 512,
            signatureAttemptsPerMinute = 720
        ),
        nowMs = nowMs,
        scheduleTimer = scheduleTimer,
        jitterDelayMs = jitterDelayMs
    )

    private val timeline = CoreBridgeTimelineTracker()
    private var participantPruneScheduled = false
    private var participantPruneGeneration = 0L

    var isEnabled: Boolean = false
        private set
    var nearbyOnly: Boolean = false
        private set
    var activeCell: String? = null
        private set
    private var activeCellLiveToken: Long? = null
    private var subscribedCells: Set<String> = emptySet()
    private var lastPresenceAtMs: Long = Long.MIN_VALUE

    var uplinksSent: Long = 0L
        private set
    var uplinksAccepted: Long = 0L
        private set
    var downlinksSent: Long = 0L
        private set
    var downlinksReceived: Long = 0L
        private set
    var rendezvousInjected: Long = 0L
        private set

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
        participants = timeline.sortedParticipants().map {
            BridgedParticipant(it.pubkey, it.nickname, it.lastSeenMs.toLong())
        }
    )

    fun setEnabled(enabled: Boolean) {
        if (enabled == isEnabled) return
        isEnabled = enabled
        nearbyOnly = false
        if (!enabled) {
            closeRendezvous()
            relay.clearQueuesAndRateState()
            timeline.clearOnDisable()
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
        nearbyOnly = enabled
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
        relay.clearPendingDownlinks()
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
            relay.markPublished(event.id)
            timeline.markInjectedEvent(event.id) // Our own timeline already holds this message.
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
        relay.markPublished(event.id)
        timeline.markInjectedEvent(event.id) // Our own timeline already holds this message.
        uplinksSent++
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
            relay.markPublished(event.id)
        }
    }

    /** Entry point for events arriving on the `#r` rendezvous relay subscription. */
    fun handleRendezvousEvent(event: NostrEvent) {
        if (!isEnabled) return
        val cell = event.tagValue("r") ?: return
        if (cell !in subscribedCells || relay.hasPublished(event.id)) return
        val classified = classify(event, cell) ?: return
        if (!relay.allowSignatureAttempt() || !verifySignature(event)) return
        if (isOwnRendezvousEvent(event, cell)) {
            relay.markPublished(event.id)
            return
        }
        if (deps.isSenderBlocked(event.pubkey)) return
        if (!timeline.markReceivedEvent(event.id) || !allowInbound(event.pubkey)) return

        when (classified) {
            ClassifiedEvent.Presence -> recordParticipant(event.pubkey, nickname = null)
            is ClassifiedEvent.Message -> {
                val message = classified.inbound
                val localRadio = message.radioMessageIdHint?.let(::radioCopyAlreadyPresent) == true
                if (!localRadio && inject(message)) {
                    rendezvousInjected++
                    recordParticipant(event.pubkey, message.participantNickname)
                }
                if (!localRadio) {
                    relay.enqueueDownlink(
                        scope = cell,
                        event = event,
                        useJitter = true,
                        radioMessageIdHint = message.radioMessageIdHint,
                        shouldSuppressAtSend = ::shouldSuppressDownlinkAtSend,
                        emitBroadcast = ::emitDownlinkBroadcast
                    )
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
        val matchingEventIds = timeline.onAuthenticatedRadioMessage(stableMessageId)
        for (eventId in matchingEventIds) {
            deps.removeInjectedBridgeMessage(eventId)
        }
        relay.removePendingDownlinksByRadioHint(stableMessageId)
    }

    /** Handles incoming `NOSTR_CARRIER` packets for bridge directions; fails closed before Schnorr verification. */
    fun handleMeshCarrier(
        carrier: NostrCarrierPacket,
        fromPeerId: String,
        directedToUs: Boolean
    ): Boolean = when (carrier.direction) {
        NostrCarrierPacket.Direction.TO_BRIDGE -> {
            if (!directedToUs) false else handleUplinkDeposit(carrier, fromPeerId)
        }
        NostrCarrierPacket.Direction.FROM_BRIDGE -> {
            if (directedToUs) false else handleDownlinkBroadcast(carrier)
        }
        NostrCarrierPacket.Direction.TO_GATEWAY,
        NostrCarrierPacket.Direction.FROM_GATEWAY -> false
    }

    /**
     * Verifies a directed `TO_BRIDGE` carrier addressed to another bridge peer before relaying.
     *
     * Deliberately NOT gated on [isEnabled]: relay phones with Mesh Bridge off still forward valid
     * uplinks toward a reachable bridge while failing closed on malformed framing, non-canonical
     * precision-6 cells, unsupported kinds, mismatched `#r` tags, stale timestamps, or invalid
     * Schnorr signatures without depositing, publishing, or injecting locally.
     */
    fun verifyDirectedCarrierForRelay(carrier: NostrCarrierPacket): Boolean {
        if (carrier.direction != NostrCarrierPacket.Direction.TO_BRIDGE) return false
        val (_, event) = structurallyValidEvent(carrier) ?: return false
        if (relay.isAlreadyRelayedOrKnown(event.id)) {
            return false
        }
        if (!relay.allowSignatureAttempt() || !verifySignature(event)) return false
        return relay.markRelayedDirected(event.id)
    }

    fun flushQueuedUplinks() {
        if (!isEnabled || !deps.isRelaysConnected()) return
        relay.drainQueuedUplinks { item ->
            if (deps.publishToCellRelays(item.event, item.scope, liveLocationToken = null)) {
                relay.markPublished(item.event.id)
                true
            } else {
                false
            }
        }
    }

    /** Immediately removes a newly blocked sender from the active bridged participant roster. */
    fun onSenderBlocked(pubkeyHex: String) {
        if (timeline.removeParticipant(pubkeyHex)) {
            emitState()
        }
    }

    fun wipe() {
        isEnabled = false
        nearbyOnly = false
        closeRendezvous()
        val hadCell = activeCell != null
        activeCell = null
        activeCellLiveToken = null
        lastPresenceAtMs = Long.MIN_VALUE
        relay.resetAll()
        timeline.resetAll()
        participantPruneScheduled = false
        participantPruneGeneration++
        if (hadCell) deps.onActiveCellChanged(null, null)
        emitState()
    }

    internal val queuedUplinkCount: Int get() = relay.queuedUplinkCount
    internal val pendingDownlinkCount: Int get() = relay.pendingDownlinkCount
    internal val activeSubscribedCells: Set<String> get() = subscribedCells

    private fun handleUplinkDeposit(carrier: NostrCarrierPacket, depositor: String): Boolean {
        if (!isEnabled) return false
        // Verify Schnorr before charging the per-depositor rate limit so spoofed unsigned
        // senderIDs with invalid signatures cannot exhaust a legitimate depositor's quota.
        val (cell, event) = structurallyValidEvent(carrier) ?: return false
        if (relay.isAlreadyHandledForUplink(event.id)) return false
        if (!relay.allowSignatureAttempt() || !verifySignature(event)) return false
        if (!relay.allowUplinkDeposit(depositor)) return false

        val accepted = if (deps.isRelaysConnected()) {
            // Peer-deposited events belong to the depositor's cell, not our live GPS token.
            if (deps.publishToCellRelays(event, cell, liveLocationToken = null)) {
                relay.markPublished(event.id)
                true
            } else {
                relay.enqueueUplink(CarrierRelayEngine.QueuedUplink(depositor, cell, event))
            }
        } else {
            relay.enqueueUplink(CarrierRelayEngine.QueuedUplink(depositor, cell, event))
        }
        if (accepted) uplinksAccepted++
        return true
    }

    private fun handleDownlinkBroadcast(carrier: NostrCarrierPacket): Boolean {
        // Passive radio reception: deliberately NOT gated on isEnabled.
        val (cell, event) = structurallyValidEvent(carrier) ?: return false
        if (!relay.allowSignatureAttempt() || !verifySignature(event)) return false
        // Check publishedEventIds AFTER Schnorr verification so an attacker reusing a known
        // published event ID with bogus content/signature cannot be relayed across the mesh.
        if (relay.hasPublished(event.id)) {
            return true
        }
        // Mark AFTER signature verification so forged copies never poison loop suppression.
        val firstMeshArrival = relay.markMeshBroadcast(event.id)
        if (!firstMeshArrival || !timeline.markReceivedEvent(event.id) || !allowInbound(event.pubkey)) {
            return true
        }
        if (isOwnRendezvousEvent(event, cell)) {
            relay.markPublished(event.id)
            return true
        }
        if (deps.isSenderBlocked(event.pubkey)) return true
        val classified = classify(event, cell) as? ClassifiedEvent.Message ?: return true
        downlinksReceived++
        if (inject(classified.inbound)) {
            recordParticipant(event.pubkey, classified.inbound.participantNickname)
        }
        return true
    }

    private fun shouldSuppressDownlinkAtSend(pending: CarrierRelayEngine.PendingDownlink): Boolean {
        if (!isEnabled || pending.scope !in subscribedCells) return true
        val classified = classify(pending.event, pending.scope) as? ClassifiedEvent.Message
            ?: return true
        return classified.inbound.radioMessageIdHint?.let(::radioCopyAlreadyPresent) == true
    }

    private fun emitDownlinkBroadcast(pending: CarrierRelayEngine.PendingDownlink): Boolean {
        if (!isEnabled || pending.scope !in subscribedCells) return false
        val carrier = NostrCarrierPacket.fromNostrEvent(
            NostrCarrierPacket.Direction.FROM_BRIDGE,
            pending.scope,
            pending.event
        ) ?: return false
        val encoded = carrier.encode()
        val sent = deps.runWithLiveLocationConsent(activeCellLiveToken) {
            if (!isEnabled || pending.scope !in subscribedCells) {
                false
            } else {
                deps.broadcastCarrierToMesh(encoded)
                true
            }
        }
        if (!sent) return false
        downlinksSent++
        return true
    }

    private fun inject(message: InboundBridgeMessage): Boolean {
        if (!timeline.markInjectedEvent(message.messageID)) return false
        if (message.radioMessageIdHint?.let(::radioCopyAlreadyPresent) == true) return false
        if (!deps.injectInboundBridgeMessage(message)) return false
        message.radioMessageIdHint?.let { recordRadioAlias(message.messageID, it) }
        return true
    }

    private fun radioCopyAlreadyPresent(stableMessageId: String): Boolean =
        timeline.hasObservedRadioMessage(stableMessageId) ||
            deps.isRadioMessagePresent(stableMessageId)

    private fun recordRadioAlias(eventId: String, radioMessageId: String) {
        val candidates = timeline.recordRadioAlias(eventId, radioMessageId)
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
            timeline.evictRadioAliases(dead)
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

    private fun structurallyValidEvent(carrier: NostrCarrierPacket): Pair<String, NostrEvent>? {
        if (carrier.eventJson.size > NostrCarrierPacket.MAX_EVENT_JSON_BYTES) return null
        val cell = GeohashValidation.canonicalBridgeCell(carrier.geohash) ?: return null
        if (cell != carrier.geohash) return null
        val event = carrier.toNostrEvent() ?: return null
        if (classify(event, cell) == null) return null
        return cell to event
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
                nowMs = nowMs().coerceAtLeast(0L).toULong()
            )
        ) {
            BridgeClassifiedEvent.Invalid -> null
            BridgeClassifiedEvent.Presence -> ClassifiedEvent.Presence
            is BridgeClassifiedEvent.Message -> ClassifiedEvent.Message(
                InboundBridgeMessage(
                    messageID = res.message.messageId,
                    radioMessageIdHint = res.message.radioMessageIdHint,
                    senderNickname = res.message.senderNickname,
                    participantNickname = res.message.participantNickname,
                    senderPubkey = res.message.senderPubkey,
                    content = res.message.content,
                    timestampMs = res.message.timestampMs
                )
            )
        }
    }

    private fun isOwnRendezvousEvent(event: NostrEvent, cell: String): Boolean {
        if (cell != activeCell && cell !in subscribedCells) return false
        val own = deps.deriveBridgeIdentity(cell) ?: return false
        return own.publicKeyHex.equals(event.pubkey, ignoreCase = true)
    }

    private fun allowInbound(signerPubkey: String): Boolean =
        timeline.allowInbound(signerPubkey, nowMs().coerceAtLeast(0L).toULong())

    private fun recordParticipant(pubkey: String, nickname: String?) {
        timeline.recordParticipant(pubkey, nickname, nowMs().coerceAtLeast(0L).toULong())
        scheduleParticipantPruneIfNeeded()
        emitState()
    }

    private fun scheduleParticipantPruneIfNeeded() {
        if (participantPruneScheduled) return
        val delayMs = timeline.nextParticipantPruneDelayMs(nowMs().coerceAtLeast(0L).toULong())?.toLong()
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
        if (timeline.pruneParticipants(nowMs().coerceAtLeast(0L).toULong())) emitState()
    }

    private fun emitState() {
        deps.onStateChanged(uiState())
    }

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
