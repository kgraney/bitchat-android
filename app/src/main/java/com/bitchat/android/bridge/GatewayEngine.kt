package com.bitchat.android.bridge

import com.bitchat.android.model.NostrCarrierPacket
import com.bitchat.android.nostr.NostrEvent
import com.bitchat.android.nostr.NostrKind
import com.bitchat.android.nostr.NostrProtocol
import com.bitchat.core.GatewayCarrierOutcome
import com.bitchat.core.GatewaySession as CoreGatewaySession
import com.bitchat.core.PendingDownlinkItem as CorePendingDownlinkItem
import com.bitchat.core.gatewayIsEventFresh
import com.bitchat.core.gatewayValidateEventStructure

/**
 * Pure, testable policy engine for Internet Gateway mode (`TO_GATEWAY=0x01`, `FROM_GATEWAY=0x02`,
 * capability bit 2), backed by the shared Rust [CoreGatewaySession] state machine in `bitchat-core`
 * (including real BIP-340 Schnorr verification before depositor quota charging, offline-island
 * `FROM_GATEWAY` fanout, and NIP-09 kind-5 Place Feed deletion support).
 *
 * Roles:
 * - **Gateway (requires `isEnabled == true`):** accepts directed `TO_GATEWAY` signed geohash
 *   events from mesh-only peers and publishes them to geo relays; rebroadcasts inbound relay
 *   events for the active geohash channel onto the mesh as `FROM_GATEWAY` broadcasts.
 * - **Mesh-only sender (always active when relays are offline):** hands locally signed geohash
 *   events to a reachable mesh peer advertising `PeerCapabilities.GATEWAY`.
 * - **Receiver (always active, passive):** verifies and injects `FROM_GATEWAY` broadcasts for
 *   the geohash channel currently viewed on this device.
 *
 * All external I/O is injected via [Dependencies] so tests run deterministically with zero Android
 * or network dependencies.
 */
internal class GatewayEngine(
    private val deps: Dependencies,
    private val nowMs: () -> Long = System::currentTimeMillis,
    private val scheduleTimer: (delayMs: Long, action: () -> Unit) -> Unit = { _, _ -> }
) {
    interface Dependencies {
        fun publishToGeohashRelays(event: NostrEvent, geohash: String): Boolean
        fun broadcastCarrierToMesh(payload: ByteArray)
        fun sendCarrierToPeer(payload: ByteArray, peerId: String): Boolean
        fun availableGatewayPeers(): List<String>
        fun isRelaysConnected(): Boolean
        fun currentGeohash(): String?
        fun injectInboundGeohashEvent(event: NostrEvent, geohash: String)
        /**
         * Canonical lowercase geohash cells currently open in Place Feed (empty when closed or
         * when live-location consent has been revoked).
         */
        fun activePlaceFeedGeohashes(): Set<String> = emptySet()
        /**
         * Injects a verified Place Feed event (`kind 1`, `7`, `5`) into the active Place Feed
         * session through the same validation, dedup, expiration, and deletion pipeline as relays.
         */
        fun injectInboundPlaceFeedEvent(event: NostrEvent, geohash: String) {}
        fun acceptsLiveLocationToken(token: Long): Boolean = true
        fun runWithLiveLocationConsent(
            liveLocationToken: Long?,
            action: () -> Boolean
        ): Boolean {
            if (liveLocationToken != null && !acceptsLiveLocationToken(liveLocationToken)) {
                return false
            }
            return action()
        }
    }

    private val session = CoreGatewaySession()
    private var downlinkDrainScheduled = false
    private var downlinkDrainGeneration = 0L

    val isEnabled: Boolean get() = session.isEnabled()

    val uplinksSent: Long get() = session.counters().uplinksSent.toLong()
    val uplinksAccepted: Long get() = session.counters().uplinksAccepted.toLong()
    val downlinksSent: Long get() = session.counters().downlinksSent.toLong()
    val downlinksReceived: Long get() = session.counters().downlinksReceived.toLong()

    fun setEnabled(enabled: Boolean) {
        if (enabled == isEnabled) return
        session.setEnabled(enabled)
        if (!enabled) {
            resetDownlinkDrainTimer()
        }
    }

    /**
     * Handles an incoming `NOSTR_CARRIER` packet for gateway directions.
     *
     * Returns true only after addressing, structural, freshness, kind, geohash-tag, and Schnorr
     * signature checks succeed inside `bitchat-core` so malformed or forged carriers never refresh
     * peer liveness or get relayed across the mesh.
     */
    fun handleMeshCarrier(
        carrier: NostrCarrierPacket,
        fromPeerId: String,
        directedToUs: Boolean
    ): Boolean {
        return when (
            val outcome = session.admitMeshCarrierBytes(
                carrierBytes = carrier.encode(),
                fromPeerId = fromPeerId,
                directedToUs = directedToUs,
                relaysConnected = deps.isRelaysConnected(),
                nowMs = nowMsU64()
            )
        ) {
            GatewayCarrierOutcome.Rejected -> false
            is GatewayCarrierOutcome.AcceptedUplink -> {
                val event = NostrEvent.fromJsonString(outcome.eventJson)
                    ?: carrier.toNostrEvent()
                    ?: return false
                if (outcome.shouldPublishNow) {
                    val published = deps.publishToGeohashRelays(event, outcome.geohash)
                    session.recordUplinkPublishResult(
                        depositor = fromPeerId,
                        scope = outcome.geohash,
                        eventId = event.id,
                        createdAtSecs = event.createdAt.toLong(),
                        eventJson = outcome.eventJson,
                        published = published
                    )
                }
                injectIfRelevant(event, outcome.geohash)
                drainPendingDownlinks()
                true
            }
            is GatewayCarrierOutcome.DeliverDownlink -> {
                if (outcome.shouldInject) {
                    val event = NostrEvent.fromJsonString(outcome.eventJson) ?: carrier.toNostrEvent()
                    if (event != null) {
                        injectIfRelevant(event, outcome.geohash)
                    }
                }
                true
            }
        }
    }

    /**
     * Verifies a directed `TO_GATEWAY` carrier addressed to another gateway peer before relaying.
     *
     * Deliberately NOT gated on [isEnabled]: relay phones with Mesh Bridge off still forward valid
     * uplinks toward a reachable gateway while failing closed on malformed framing, unsupported
     * kinds, mismatched `#g` tags, stale timestamps, or invalid Schnorr signatures without
     * depositing, publishing, or injecting locally.
     */
    fun verifyDirectedCarrierForRelay(carrier: NostrCarrierPacket): Boolean =
        session.verifyDirectedCarrierBytesForRelay(carrier.encode(), nowMsU64())

    /**
     * Hands a locally signed geohash event to a reachable mesh gateway peer when no Nostr relay
     * connection is available. Returns true when handed to a gateway peer.
     */
    fun uplinkViaMesh(
        event: NostrEvent,
        geohash: String,
        liveLocationToken: Long? = null
    ): Boolean {
        if (liveLocationToken != null && !deps.acceptsLiveLocationToken(liveLocationToken)) {
            return false
        }
        if (deps.isRelaysConnected()) return false
        val canonical = GeohashValidation.canonicalize(geohash) ?: return false
        if (!validateGatewayEvent(event, canonical, isDownlink = false)) {
            return false
        }
        if (session.hasSeenOutboundEvent(event.id)) {
            return false
        }
        val gatewayPeer = deps.availableGatewayPeers().firstOrNull() ?: return false
        val carrier = NostrCarrierPacket.fromNostrEvent(
            NostrCarrierPacket.Direction.TO_GATEWAY,
            canonical,
            event
        ) ?: return false
        val encoded = carrier.encode()
        val sent = deps.runWithLiveLocationConsent(liveLocationToken) {
            deps.sendCarrierToPeer(encoded, gatewayPeer)
        }
        if (!sent) return false
        session.markUplinkSent(event.id)
        return true
    }

    /**
     * Rebroadcasts an inbound relay event for [geohash] onto the mesh as a `FROM_GATEWAY` carrier
     * within the downlink airtime budget.
     */
    fun rebroadcastRelayEvent(
        event: NostrEvent,
        geohash: String,
        signatureAlreadyVerified: Boolean = false,
        liveLocationToken: Long? = null
    ) {
        if (!isEnabled) return
        if (liveLocationToken != null && !deps.acceptsLiveLocationToken(liveLocationToken)) return
        val canonical = GeohashValidation.canonicalize(geohash) ?: return
        val enqueued = session.enqueueRelayDownlinkJson(
            geohash = canonical,
            eventJson = event.toJsonString(),
            signatureAlreadyVerified = signatureAlreadyVerified,
            liveLocationToken = liveLocationToken,
            nowMs = nowMsU64()
        )
        if (enqueued) {
            drainPendingDownlinks()
        }
    }

    /** Flushes uplink deposits queued while relays were temporarily unreachable. */
    fun flushQueuedUplinks() {
        if (!isEnabled || !deps.isRelaysConnected()) return
        val snapshot = session.drainQueuedUplinks(nowMsU64())
        for (raw in snapshot) {
            val event = NostrEvent.fromJsonString(raw.eventJson) ?: continue
            if (!isFreshForUplink(event, nowMs())) continue
            val published = deps.publishToGeohashRelays(event, raw.scope)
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

    fun wipe() {
        session.wipe()
        resetDownlinkDrainTimer()
    }

    internal val queuedUplinkCount: Int get() = session.queuedUplinkCount().toInt()
    internal val pendingDownlinkCount: Int get() = session.pendingDownlinkCount().toInt()

    private fun drainPendingDownlinks() {
        val batch = session.drainDueDownlinks(nowMsU64())
        for (raw in batch.ready) {
            val event = NostrEvent.fromJsonString(raw.eventJson) ?: continue
            if (!isFreshForDownlink(event, nowMs())) continue
            if (emitDownlinkBroadcast(raw, event)) {
                session.markDownlinkEmitted(event.id, nowMsU64())
            }
        }
        scheduleDownlinkDrainIfNeeded()
    }

    private fun scheduleDownlinkDrainIfNeeded() {
        if (session.pendingDownlinkCount() == 0u || downlinkDrainScheduled) return
        val delayMs = session.nextDownlinkDrainDelayMs(nowMsU64())?.toLong() ?: return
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

    private fun injectIfRelevant(event: NostrEvent, canonicalGeohash: String) {
        if (event.kind in PLACE_FEED_CARRIED_KINDS) {
            if (canonicalGeohash in deps.activePlaceFeedGeohashes()) {
                deps.injectInboundPlaceFeedEvent(event, canonicalGeohash)
            }
        } else if (deps.currentGeohash()?.equals(canonicalGeohash, ignoreCase = true) == true) {
            deps.injectInboundGeohashEvent(event, canonicalGeohash)
        }
    }

    private fun emitDownlinkBroadcast(
        item: CorePendingDownlinkItem,
        event: NostrEvent
    ): Boolean {
        val carrier = NostrCarrierPacket.fromNostrEvent(
            NostrCarrierPacket.Direction.FROM_GATEWAY,
            item.scope,
            event
        ) ?: return false
        val encoded = carrier.encode()
        return deps.runWithLiveLocationConsent(item.liveLocationToken) {
            deps.broadcastCarrierToMesh(encoded)
            true
        }
    }

    private fun validateGatewayEvent(
        event: NostrEvent,
        canonicalGeohash: String,
        isDownlink: Boolean
    ): Boolean {
        if (event.kind < 0) return false
        val effectiveContent = if (event.kind == NostrKind.REACTION) {
            // Preserve strict single-emoji grapheme validation (empty/"+" -> heart, "-" rejected).
            NostrProtocol.parseReactionTarget(event)?.emoji ?: return false
        } else {
            event.content
        }
        return gatewayValidateEventStructure(
            kind = event.kind.toUInt(),
            content = effectiveContent,
            tags = event.tags,
            canonicalGeohash = canonicalGeohash,
            createdAtSecs = event.createdAt.toLong(),
            nowMs = nowMsU64(),
            isDownlink = isDownlink
        )
    }

    private fun isFreshForUplink(event: NostrEvent, nowMs: Long): Boolean =
        event.kind >= 0 && gatewayIsEventFresh(
            kind = event.kind.toUInt(),
            createdAtSecs = event.createdAt.toLong(),
            expirationSecs = earliestNip40ExpirationSecs(event),
            nowMs = nowMs.coerceAtLeast(0L).toULong(),
            isDownlink = false
        )

    private fun isFreshForDownlink(event: NostrEvent, nowMs: Long): Boolean =
        event.kind >= 0 && gatewayIsEventFresh(
            kind = event.kind.toUInt(),
            createdAtSecs = event.createdAt.toLong(),
            expirationSecs = earliestNip40ExpirationSecs(event),
            nowMs = nowMs.coerceAtLeast(0L).toULong(),
            isDownlink = true
        )

    private fun earliestNip40ExpirationSecs(event: NostrEvent): Long? {
        var earliest: Long? = null
        for (tag in event.tags) {
            if (tag.size >= 2 && tag[0].equals("expiration", ignoreCase = true)) {
                val expiresAt = NostrProtocol.parseExpirationEpochSeconds(tag[1]) ?: continue
                earliest = if (earliest == null || expiresAt < earliest) expiresAt else earliest
            }
        }
        return earliest
    }

    private fun nowMsU64(): ULong = nowMs().coerceAtLeast(0L).toULong()

    companion object {
        /** Freshness window for ephemeral geohash chat (`kind 20000`) and all `TO_GATEWAY` uplinks. */
        const val MAX_EVENT_AGE_MS = 15L * 60 * 1000

        /**
         * Past-age freshness window for persistent Place Feed downlinks (`FROM_GATEWAY`).
         * Future clock skew remains bounded by [MAX_EVENT_AGE_MS], and expired NIP-40 events
         * are always rejected regardless of `created_at`.
         */
        const val PLACE_FEED_MAX_DOWNLINK_AGE_MS = 24L * 60 * 60 * 1000

        /** Place Feed event kinds carried over the BLE <-> Nostr internet gateway. */
        val PLACE_FEED_CARRIED_KINDS: Set<Int> = setOf(
            NostrKind.TEXT_NOTE,
            NostrKind.REACTION,
            NostrKind.DELETION
        )

        /**
         * Event kinds permitted across the BLE <-> Nostr gateway carrier (`TO_GATEWAY` / `FROM_GATEWAY`):
         * - `EPHEMERAL_EVENT` (20000): geohash channel chat
         * - `TEXT_NOTE` (1): Place Feed posts and NIP-10 replies
         * - `REACTION` (7): Place Feed NIP-25 emoji reactions
         * - `DELETION` (5): Place Feed geohash-tagged NIP-09 deletions
         */
        val SUPPORTED_CARRIED_KINDS: Set<Int> = setOf(
            NostrKind.EPHEMERAL_EVENT,
            NostrKind.TEXT_NOTE,
            NostrKind.REACTION,
            NostrKind.DELETION
        )
    }
}
