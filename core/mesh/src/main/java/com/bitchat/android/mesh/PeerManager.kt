package com.bitchat.android.mesh

import android.util.Log
import com.bitchat.android.model.AuthenticatedPeerState
import com.bitchat.android.model.PeerCapabilities
import com.bitchat.core.MeshPeerRecord
import com.bitchat.core.MeshPeerRegistry
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import java.util.concurrent.ConcurrentHashMap

/**
 * Peer information structure with verification status
 * Compatible with iOS PeerInfo structure
 */
data class PeerInfo(
    val id: String,
    var nickname: String,
    var isConnected: Boolean,
    var isDirectConnection: Boolean,
    var noisePublicKey: ByteArray?,
    var signingPublicKey: ByteArray?,      // NEW: Ed25519 public key for verification
    var isVerifiedNickname: Boolean,       // NEW: Verification status flag
    @Volatile var lastSeen: Long,  // Using Long instead of Date for simplicity
    var capabilities: PeerCapabilities? = null, // null means a signed old-client announce omitted TLV 0x05
    var hasVerifiedAnnouncement: Boolean = false,
    /** Noise key that the preserved capability state was actually signed alongside. */
    var verifiedAnnouncementNoisePublicKey: ByteArray? = null,
    /** Precision-6 mesh-bridge rendezvous geohash cell from signed announce TLV 0x06. */
    var bridgeGeohash: String? = null,
    /** Wall-clock timestamp when the latest verified announcement was applied for this peer. */
    var verifiedAnnouncementAtMs: Long = 0L
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as PeerInfo

        if (id != other.id) return false
        if (nickname != other.nickname) return false
        if (isConnected != other.isConnected) return false
        if (isDirectConnection != other.isDirectConnection) return false
        if (noisePublicKey != null) {
            if (other.noisePublicKey == null) return false
            if (!noisePublicKey.contentEquals(other.noisePublicKey)) return false
        } else if (other.noisePublicKey != null) return false
        if (signingPublicKey != null) {
            if (other.signingPublicKey == null) return false
            if (!signingPublicKey.contentEquals(other.signingPublicKey)) return false
        } else if (other.signingPublicKey != null) return false
        if (isVerifiedNickname != other.isVerifiedNickname) return false
        if (lastSeen != other.lastSeen) return false
        if (capabilities != other.capabilities) return false
        if (hasVerifiedAnnouncement != other.hasVerifiedAnnouncement) return false
        val thisVerifiedAnnouncementKey = verifiedAnnouncementNoisePublicKey
        val otherVerifiedAnnouncementKey = other.verifiedAnnouncementNoisePublicKey
        if (thisVerifiedAnnouncementKey != null) {
            if (otherVerifiedAnnouncementKey == null) return false
            if (!thisVerifiedAnnouncementKey.contentEquals(otherVerifiedAnnouncementKey)) return false
        } else if (otherVerifiedAnnouncementKey != null) return false
        if (bridgeGeohash != other.bridgeGeohash) return false
        if (verifiedAnnouncementAtMs != other.verifiedAnnouncementAtMs) return false

        return true
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + nickname.hashCode()
        result = 31 * result + isConnected.hashCode()
        result = 31 * result + isDirectConnection.hashCode()
        result = 31 * result + (noisePublicKey?.contentHashCode() ?: 0)
        result = 31 * result + (signingPublicKey?.contentHashCode() ?: 0)
        result = 31 * result + isVerifiedNickname.hashCode()
        result = 31 * result + lastSeen.hashCode()
        result = 31 * result + (capabilities?.hashCode() ?: 0)
        result = 31 * result + hasVerifiedAnnouncement.hashCode()
        result = 31 * result + (verifiedAnnouncementNoisePublicKey?.contentHashCode() ?: 0)
        result = 31 * result + (bridgeGeohash?.hashCode() ?: 0)
        result = 31 * result + verifiedAnnouncementAtMs.hashCode()
        return result
    }
}

/**
 * Manages active peers, nicknames, RSSI tracking, historical verified identities, and peer
 * fingerprints.
 *
 * All peer registry state (Noise 0x21 Ed25519 supremacy, TOFU pinning, monotonic verified
 * announcements, 180 s stale eviction, and the 6-hour historical verified-peer cache with its
 * 64-entry FIFO orphan cap) is delegated to shared Rust `MeshPeerRegistry` in `bitchat-core`.
 */
class PeerManager(
    cleanupDispatcher: CoroutineDispatcher = Dispatchers.IO
) {

    companion object {
        private const val TAG = "PeerManager"
        @androidx.annotation.VisibleForTesting
        const val MAX_HISTORICAL_PEERS = 500
        @androidx.annotation.VisibleForTesting
        const val MAX_UNREFERENCED_HISTORICAL_PEERS = 64
        @androidx.annotation.VisibleForTesting
        const val UNREFERENCED_HISTORICAL_PEER_GRACE_MS = 30_000L
        @androidx.annotation.VisibleForTesting
        const val HISTORICAL_PEER_MAX_AGE_MS =
            AnnouncementIdentityValidator.HISTORICAL_MAX_AGE_MS
    }

    // Injectable clocks for deterministic expiry and FIFO eviction tests
    @androidx.annotation.VisibleForTesting
    var clockMs: () -> Long = { System.currentTimeMillis() }
    @androidx.annotation.VisibleForTesting
    var monoClockMs: () -> Long = { System.nanoTime() / 1_000_000L }

    // Centralized timeout from AppConstants
    private val stalePeerTimeoutMs: Long = com.bitchat.android.util.AppConstants.Mesh.STALE_PEER_TIMEOUT_MS

    // Shared Rust peer registry (active peers, authenticated 0x21 set, 6h historical peer store)
    private val registry = MeshPeerRegistry(stalePeerTimeoutMs.toULong())

    // RSSI readings can arrive before an announce populates the peer record; keep a fallback map.
    private val peerRSSI = ConcurrentHashMap<String, Int>()
    private val announcedPeers = ConcurrentHashMap.newKeySet<String>()
    private val announcedToPeers = ConcurrentHashMap.newKeySet<String>()

    // Centralized fingerprint management
    private val fingerprintManager = PeerFingerprintManager.getInstance()

    // Delegate for callbacks
    var delegate: PeerManagerDelegate? = null

    // Callback to check if a peer is directly connected (injected by BluetoothMeshService)
    var isPeerDirectlyConnected: ((String) -> Boolean)? = null

    // Coroutines (initialize cleanupWakeup BEFORE init launches startPeriodicCleanup)
    private val managerScope = CoroutineScope(cleanupDispatcher + SupervisorJob())
    private val cleanupWakeup = Channel<Unit>(Channel.CONFLATED)

    init {
        startPeriodicCleanup()
    }

    private fun nowMsU64(): ULong = clockMs().coerceAtLeast(0L).toULong()
    private fun monoNowMsU64(): ULong = monoClockMs().coerceAtLeast(0L).toULong()

    private fun MeshPeerRecord.toPeerInfo(applyDynamicDirect: Boolean = true): PeerInfo {
        val isDirect = if (applyDynamicDirect) {
            isPeerDirectlyConnected?.invoke(peerId) ?: isDirectConnection
        } else {
            isDirectConnection
        }
        return PeerInfo(
            id = peerId,
            nickname = nickname,
            isConnected = isConnected,
            isDirectConnection = isDirect,
            noisePublicKey = noisePublicKey,
            signingPublicKey = signingPublicKey,
            isVerifiedNickname = isVerifiedNickname,
            lastSeen = lastSeenMs.toLong(),
            capabilities = capabilitiesRaw?.let { PeerCapabilities(it.toLong()) },
            hasVerifiedAnnouncement = hasVerifiedAnnouncement,
            verifiedAnnouncementNoisePublicKey = verifiedAnnouncementNoisePublicKey,
            bridgeGeohash = bridgeGeohash,
            verifiedAnnouncementAtMs = verifiedAnnouncementAtMs.toLong()
        )
    }

    // MARK: - New PeerInfo-based methods

    /**
     * Update peer information with verification data
     * Similar to iOS updatePeer method
     */
    fun updatePeerInfo(
        peerID: String,
        nickname: String,
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
        isVerified: Boolean
    ): Boolean {
        val existing = registry.getPeer(peerID)
        return updatePeerInfoInternal(
            peerID = peerID,
            nickname = nickname,
            noisePublicKey = noisePublicKey,
            signingPublicKey = signingPublicKey,
            isVerified = isVerified,
            capabilities = existing?.capabilitiesRaw?.let { PeerCapabilities(it.toLong()) },
            hasVerifiedAnnouncement = existing?.hasVerifiedAnnouncement == true,
            verifiedAnnouncementNoisePublicKey = existing?.verifiedAnnouncementNoisePublicKey,
            bridgeGeohash = existing?.bridgeGeohash,
            verifiedAnnouncementAtMs = existing?.verifiedAnnouncementAtMs?.toLong() ?: 0L
        )
    }

    /**
     * Apply the exact capability state from a signature-verified announce.
     * A null value is meaningful: the peer signed an old-format announce that
     * omitted TLV 0x05. Normal peer refreshes use [updatePeerInfo] and retain
     * the last signed capability state instead of accidentally erasing it.
     */
    fun updatePeerInfoFromVerifiedAnnouncement(
        peerID: String,
        nickname: String,
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
        isVerified: Boolean,
        capabilities: PeerCapabilities?,
        bridgeGeohash: String? = null,
        announcementAtMs: Long = System.currentTimeMillis()
    ): Boolean = updatePeerInfoInternal(
        peerID = peerID,
        nickname = nickname,
        noisePublicKey = noisePublicKey,
        signingPublicKey = signingPublicKey,
        isVerified = isVerified,
        capabilities = capabilities,
        hasVerifiedAnnouncement = true,
        verifiedAnnouncementNoisePublicKey = noisePublicKey.copyOf(),
        bridgeGeohash = bridgeGeohash,
        verifiedAnnouncementAtMs = announcementAtMs
    )

    /** Replace capability/Ed identity from Noise 0x21 in one peer-map mutation. */
    @Synchronized
    fun applyAuthenticatedPeerState(
        peerID: String,
        authenticatedNoisePublicKey: ByteArray,
        state: AuthenticatedPeerState
    ) {
        val changed = registry.applyAuthenticatedPeerState(
            peerId = peerID,
            authenticatedNoisePublicKey = authenticatedNoisePublicKey,
            authenticatedSigningPublicKey = state.signingPublicKey,
            authenticatedCapabilitiesRaw = state.capabilities.rawValue.toULong(),
            nowMs = nowMsU64()
        )
        cleanupWakeup.trySend(Unit)
        if (changed) notifyPeerListUpdate()
    }

    @Synchronized
    private fun updatePeerInfoInternal(
        peerID: String,
        nickname: String,
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
        isVerified: Boolean,
        capabilities: PeerCapabilities?,
        hasVerifiedAnnouncement: Boolean,
        verifiedAnnouncementNoisePublicKey: ByteArray?,
        bridgeGeohash: String? = null,
        verifiedAnnouncementAtMs: Long = 0L
    ): Boolean {
        if (peerID == "unknown") return false

        val result = registry.updatePeerInfo(
            peerId = peerID,
            nickname = nickname,
            noisePublicKey = noisePublicKey,
            signingPublicKey = signingPublicKey,
            isVerified = isVerified,
            capabilitiesRaw = capabilities?.rawValue?.toULong(),
            hasVerifiedAnnouncement = hasVerifiedAnnouncement,
            verifiedAnnouncementNoisePublicKey = verifiedAnnouncementNoisePublicKey,
            bridgeGeohash = bridgeGeohash,
            verifiedAnnouncementAtMs = verifiedAnnouncementAtMs.coerceAtLeast(0L).toULong(),
            nowMs = nowMsU64()
        )
        cleanupWakeup.trySend(Unit)

        if (result.isNewVerifiedPeer) {
            announcedPeers.add(peerID)
            Log.d(TAG, "🆕 New verified peer: $nickname ($peerID)")
        } else if (isVerified) {
            Log.d(TAG, "🔄 Updated verified peer: $nickname ($peerID)")
        } else {
            Log.d(TAG, "⚠️ Unverified peer announcement from: $nickname ($peerID)")
        }

        if (result.peerListChanged) {
            notifyPeerListUpdate()
        }

        return result.isNewVerifiedPeer
    }

    /**
     * Records a verified identity from a historical sync announcement or local archive restore so
     * departed senders' 6-hour public messages can still be signature-verified without marking the
     * peer online or mutating the active peer list.
     */
    @Synchronized
    fun recordHistoricalPeerFromVerifiedAnnouncement(
        peerID: String,
        nickname: String,
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
        announcedAtMs: Long,
        fromLivePeer: Boolean = false,
        forceReplace: Boolean = false
    ): Boolean {
        if (announcedAtMs < 0L) return false
        val recorded = registry.recordHistoricalPeer(
            peerId = peerID,
            nickname = nickname,
            noisePublicKey = noisePublicKey,
            signingPublicKey = signingPublicKey,
            announcedAtMs = announcedAtMs.toULong(),
            fromLivePeer = fromLivePeer,
            forceReplace = forceReplace,
            nowMs = nowMsU64(),
            monoNowMs = monoNowMsU64()
        )
        if (recorded) {
            cleanupWakeup.trySend(Unit)
        }
        return recorded
    }

    /**
     * Promotes a sync-learned historical peer entry once a cryptographically verified message
     * arrives from them so unreferenced orphan announces can no longer evict them.
     */
    @Synchronized
    fun promoteHistoricalPeer(peerID: String) {
        registry.promoteHistoricalPeer(peerID, monoNowMsU64())
    }

    /**
     * Returns an offline verified [PeerInfo] for signature verification of 6-hour public messages
     * when the sender is no longer online, or null if absent/expired.
     */
    fun getHistoricalPeerInfo(peerID: String): PeerInfo? =
        registry.getHistoricalPeer(peerID, nowMsU64(), monoNowMsU64())?.toPeerInfo(applyDynamicDirect = false)

    /**
     * Get peer info with dynamic direct connection status
     */
    fun getPeerInfo(peerID: String): PeerInfo? =
        registry.getPeer(peerID)?.toPeerInfo(applyDynamicDirect = true)

    /**
     * Check if peer is verified
     */
    fun isPeerVerified(peerID: String): Boolean =
        registry.getPeer(peerID)?.isVerifiedNickname == true

    /**
     * Get all verified peers with dynamic direct connection status
     */
    fun getVerifiedPeers(): Map<String, PeerInfo> =
        registry.verifiedPeers().associate { record ->
            record.peerId to record.toPeerInfo(applyDynamicDirect = true)
        }

    /**
     * Precision-6 bridge geohash cell advertised by any connected verified peer (TLV 0x06).
     */
    fun getAdvertisedBridgeGeohash(): String? = registry.advertisedBridgeGeohash()

    // MARK: - Legacy Methods (maintained for compatibility)

    /**
     * Update peer last seen timestamp
     */
    fun updatePeerLastSeen(peerID: String) {
        if (peerID != "unknown") {
            registry.updateLastSeen(peerID, nowMsU64())
        }
    }

    /**
     * Add or update peer with nickname
     * Maintained for compatibility. Uses shared Rust MeshPeerRegistry.
     */
    fun addOrUpdatePeer(peerID: String, nickname: String): Boolean {
        if (peerID == "unknown") return false

        val result = registry.addOrUpdateLegacyPeer(peerID, nickname, nowMsU64(), monoNowMsU64())
        result.evictedStalePeerIds.forEach { stalePeerID ->
            peerRSSI.remove(stalePeerID)
            announcedPeers.remove(stalePeerID)
            announcedToPeers.remove(stalePeerID)
            fingerprintManager.removePeer(stalePeerID)
            try { delegate?.onPeerRemoved(stalePeerID) } catch (_: Exception) {}
        }
        cleanupWakeup.trySend(Unit)

        if (result.isFirstAnnounce) {
            announcedPeers.add(peerID)
            notifyPeerListUpdate()
            return true
        }
        Log.d(TAG, "Updated peer: $peerID ($nickname)")
        return false
    }

    /**
     * Remove peer
     */
    fun removePeer(peerID: String, notifyPeerList: Boolean = true) {
        val removed = synchronized(this) {
            registry.removePeer(peerID, nowMsU64(), monoNowMsU64())
        }
        peerRSSI.remove(peerID)
        announcedPeers.remove(peerID)
        announcedToPeers.remove(peerID)

        // Also remove fingerprint mappings
        fingerprintManager.removePeer(peerID)

        if (removed != null) {
            // Lifecycle cleanup must always run. Callers may suppress only the
            // intermediate peer-list update while atomically replacing a peer.
            try { delegate?.onPeerRemoved(peerID) } catch (_: Exception) {}
            if (notifyPeerList) {
                notifyPeerListUpdate()
            }
        }
    }

    /**
     * Update peer RSSI
     */
    fun updatePeerRSSI(peerID: String, rssi: Int) {
        if (peerID != "unknown") {
            peerRSSI[peerID] = rssi
            registry.updateRssi(peerID, rssi)
        }
    }

    /**
     * Check if peer has been announced to
     */
    fun hasAnnouncedToPeer(peerID: String): Boolean = registry.hasAnnouncedTo(peerID)

    /**
     * Mark peer as announced to
     */
    fun markPeerAsAnnouncedTo(peerID: String) {
        announcedToPeers.add(peerID)
        registry.markAnnouncedTo(peerID)
    }

    /**
     * Check if peer is active
     */
    fun isPeerActive(peerID: String): Boolean = registry.getPeer(peerID)?.isConnected == true

    /**
     * Get peer nickname
     */
    fun getPeerNickname(peerID: String): String? = registry.getPeer(peerID)?.nickname

    /**
     * Get all peer nicknames
     */
    fun getAllPeerNicknames(): Map<String, String> =
        registry.allPeers().associate { it.peerId to it.nickname }

    /**
     * Get all peer RSSI values
     */
    fun getAllPeerRSSI(): Map<String, Int> = peerRSSI.toMap()

    /**
     * Get list of active peer IDs
     */
    fun getActivePeerIDs(): List<String> = registry.activePeerIds()

    /**
     * Get active peer count
     */
    fun getActivePeerCount(): Int = registry.activePeerIds().size

    /**
     * Clear all peer data
     */
    fun clearAllPeers() {
        synchronized(this) {
            registry.clear()
        }
        peerRSSI.clear()
        announcedPeers.clear()
        announcedToPeers.clear()

        // Also clear fingerprint mappings
        fingerprintManager.clearAllFingerprints()

        notifyPeerListUpdate()
    }

    /**
     * Get debug information
     */
    fun getDebugInfo(addressPeerMap: Map<String, String>? = null): String {
        val now = System.currentTimeMillis()
        val activeIds = getActivePeerIDs().toSet()
        return buildString {
            appendLine("=== Peer Manager Debug Info ===")
            appendLine("Active Peers: ${activeIds.size}")
            registry.allPeers().forEach { record ->
                val peerID = record.peerId
                val info = record.toPeerInfo(applyDynamicDirect = true)
                val timeSince = (now - info.lastSeen) / 1000
                val rssi = peerRSSI[peerID]?.let { "${it} dBm" } ?: "No RSSI"
                val deviceAddress = addressPeerMap?.entries?.find { it.value == peerID }?.key
                val addressInfo = deviceAddress?.let { " [Device: $it]" } ?: " [Device: Unknown]"
                val status = if (activeIds.contains(peerID)) "ACTIVE" else "INACTIVE"
                val direct = if (info.isDirectConnection) "DIRECT" else "ROUTED"
                appendLine("  - $peerID (${info.nickname})$addressInfo - $status/$direct, last seen ${timeSince}s ago, RSSI: $rssi")
            }
            appendLine("Announced Peers: ${announcedPeers.size}")
            appendLine("Announced To Peers: ${announcedToPeers.size}")
        }
    }

    /**
     * Get debug information with device addresses
     */
    fun getDebugInfoWithDeviceAddresses(addressPeerMap: Map<String, String>): String {
        return buildString {
            appendLine("=== Device Address to Peer Mapping ===")
            if (addressPeerMap.isEmpty()) {
                appendLine("No device address mappings available")
            } else {
                addressPeerMap.forEach { (deviceAddress, peerID) ->
                    val nickname = getPeerNickname(peerID) ?: "Unknown"
                    val isActive = isPeerActive(peerID)
                    val status = if (isActive) "ACTIVE" else "INACTIVE"
                    appendLine("  Device: $deviceAddress -> Peer: $peerID ($nickname) [$status]")
                }
            }
            appendLine()
            appendLine(getDebugInfo(addressPeerMap))
        }
    }

    /**
     * Notify delegate of peer list updates
     */
    private fun notifyPeerListUpdate() {
        val peerList = getActivePeerIDs()
        delegate?.onPeerListUpdated(peerList)
    }

    fun refreshPeerList() {
        notifyPeerListUpdate()
    }

    /**
     * Demand-driven cleanup of stale peers: sleeps with zero wakeups while no peers exist.
     */
    private fun startPeriodicCleanup() {
        managerScope.launch {
            while (isActive) {
                if (registry.isEmpty()) {
                    cleanupWakeup.receive()
                    continue
                }
                delay(com.bitchat.android.util.AppConstants.Mesh.PEER_CLEANUP_INTERVAL_MS)
                cleanupStalePeers()
            }
        }
    }

    /**
     * Clean up stale peers (same 3-minute threshold as iOS)
     */
    @androidx.annotation.VisibleForTesting
    fun cleanupStalePeers() {
        val stalePeerIDs = synchronized(this) {
            registry.cleanupStalePeers(nowMsU64(), monoNowMsU64())
        }
        stalePeerIDs.forEach { peerID ->
            Log.d(TAG, "Removing stale peer: $peerID")
            peerRSSI.remove(peerID)
            announcedPeers.remove(peerID)
            announcedToPeers.remove(peerID)
            fingerprintManager.removePeer(peerID)
            try { delegate?.onPeerRemoved(peerID) } catch (_: Exception) {}
        }
        if (stalePeerIDs.isNotEmpty()) {
            notifyPeerListUpdate()
            Log.d(TAG, "Cleaned up ${stalePeerIDs.size} stale peers")
        }
    }

    // MARK: - Fingerprint Management (Centralized)

    fun storeFingerprintForPeer(peerID: String, publicKey: ByteArray): String {
        return fingerprintManager.storeFingerprintForPeer(peerID, publicKey)
    }

    fun updatePeerIDMapping(oldPeerID: String?, newPeerID: String, fingerprint: String) {
        fingerprintManager.updatePeerIDMapping(oldPeerID, newPeerID, fingerprint)
    }

    fun getFingerprintForPeer(peerID: String): String? {
        return fingerprintManager.getFingerprintForPeer(peerID)
    }

    fun getPeerIDForFingerprint(fingerprint: String): String? {
        return fingerprintManager.getPeerIDForFingerprint(fingerprint)
    }

    fun hasFingerprintForPeer(peerID: String): Boolean {
        return fingerprintManager.hasFingerprintForPeer(peerID)
    }

    fun getAllPeerFingerprints(): Map<String, String> {
        return fingerprintManager.getAllPeerFingerprints()
    }

    fun clearAllFingerprints() {
        fingerprintManager.clearAllFingerprints()
    }

    fun getFingerprintDebugInfo(): String {
        return fingerprintManager.getDebugInfo()
    }

    /**
     * Shutdown the manager
     */
    fun shutdown() {
        managerScope.cancel()
        clearAllPeers()
    }
}

/**
 * Delegate interface for peer manager callbacks
 */
interface PeerManagerDelegate {
    fun onPeerListUpdated(peerIDs: List<String>)
    fun onPeerRemoved(peerID: String)
}
