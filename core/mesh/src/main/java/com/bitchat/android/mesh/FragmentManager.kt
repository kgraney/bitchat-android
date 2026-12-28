package com.bitchat.android.mesh

import android.util.Log
import com.bitchat.android.model.FragmentPayload
import com.bitchat.android.protocol.BinaryProtocol
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.protocol.MessageType
import com.bitchat.android.util.AppConstants
import com.bitchat.android.util.toHexString
import com.bitchat.core.FragmentReassembler
import com.bitchat.core.WireException
import com.bitchat.core.encodeFragmentPayload
import com.bitchat.core.planOutboundFragments
import com.bitchat.core.splitFrameIntoFragments
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel

/**
 * Manages message fragmentation and reassembly backed by shared Rust `bitchat-core`.
 *
 * Delegates route-aware outbound fragmentation (`planOutboundFragments`) and memory-bounded,
 * sender-scoped, slow-loris-protected inbound reassembly (`FragmentReassembler.androidCompat()`)
 * to `bitchat-core` while retaining demand-driven coroutine cleanup scheduling in Kotlin.
 */
class FragmentManager internal constructor(
    private val clockMs: () -> Long
) {
    constructor() : this({ System.nanoTime() / 1_000_000L })

    companion object {
        private const val TAG = "FragmentManager"
        private const val FRAGMENT_SIZE_THRESHOLD = AppConstants.Fragmentation.FRAGMENT_SIZE_THRESHOLD
        private const val MAX_FRAGMENT_SIZE = AppConstants.Fragmentation.MAX_FRAGMENT_SIZE
        private const val CLEANUP_INTERVAL = AppConstants.Fragmentation.CLEANUP_INTERVAL_MS
    }

    private val reassembler = FragmentReassembler.androidCompat()
    private val fragmentStateLock = Any()

    // Coroutines
    private val managerScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val cleanupWakeup = Channel<Unit>(Channel.CONFLATED)

    init {
        startPeriodicCleanup()
    }

    /** Generic/public packets retain the full UInt16 fragment-count range. */
    fun createFragments(packet: BitchatPacket): List<BitchatPacket> =
        createFragments(packet, 0xFFFF, null)

    /**
     * Create a fragment plan with a caller-selected count bound. Private media
     * uses 256 for cross-platform admission.
     */
    fun createFragments(packet: BitchatPacket, maxFragments: Int): List<BitchatPacket> =
        createFragments(packet, maxFragments, maxFrameBytes = null)

    /**
     * Create a fragment plan with caller-selected count, serialized frame-byte, and
     * optional per-link ATT payload bounds. Public transport sends bound both count and
     * frame bytes to the receiver's per-type reassembly ceiling; low-MTU BLE links can
     * additionally pass [maxLinkPayloadBytes] so outer fragments fit within `ATT_MTU - 3`.
     */
    fun createFragments(
        packet: BitchatPacket,
        maxFragments: Int,
        maxFrameBytes: Int?,
        maxLinkPayloadBytes: Int? = null
    ): List<BitchatPacket> {
        try {
            if (maxFragments !in 1..0xFFFF) {
                Log.w(TAG, "Rejecting invalid outbound fragment limit: $maxFragments")
                return emptyList()
            }
            if (maxFrameBytes != null && maxFrameBytes <= 0) {
                Log.w(TAG, "Rejecting invalid outbound frame byte limit: $maxFrameBytes")
                return emptyList()
            }
            if (packet.payload.size > AppConstants.Protocol.MAX_PAYLOAD_LENGTH) {
                Log.w(TAG, "Rejecting outbound packet payload above protocol cap: ${packet.payload.size}")
                return emptyList()
            }
            if (maxLinkPayloadBytes != null && maxLinkPayloadBytes < FRAGMENT_SIZE_THRESHOLD) {
                val fullData = packet.toBinaryData(padding = false) ?: return emptyList()
                if (maxFrameBytes != null && fullData.size > maxFrameBytes) {
                    Log.w(
                        TAG,
                        "Rejecting outbound frame (${fullData.size} B) exceeding cap $maxFrameBytes B"
                    )
                    return emptyList()
                }
                if (fullData.size <= maxLinkPayloadBytes) {
                    return listOf(packet)
                }
                val fragments = buildLinkBoundedFragmentPackets(
                    packet = packet,
                    encodedData = fullData,
                    maxAttPayloadBytes = maxLinkPayloadBytes,
                    maxFragments = maxFragments
                ) ?: return emptyList()
                return fragments
            }
            val fragmentId = FragmentPayload.generateFragmentID()
            val planned = planOutboundFragments(
                packet = BinaryProtocol.toCorePacket(packet),
                fragmentId = fragmentId,
                maxFragments = maxFragments.toUInt(),
                maxFrameBytes = maxFrameBytes?.toULong()
            )
            if (planned.size == 1 && planned[0].packetType == packet.type) {
                return listOf(packet)
            }
            return planned.map { coreFragment ->
                BinaryProtocol.fromCorePacket(coreFragment).let { fragment ->
                    if (packet.isSyncReply) fragment.copy(isSyncReply = true) else fragment
                }
            }
        } catch (e: WireException) {
            Log.w(TAG, "Fragment planning rejected (type=${packet.type}, payload=${packet.payload.size} bytes): ${e.message}")
            return emptyList()
        } catch (e: Exception) {
            Log.e(TAG, "Fragment creation failed (type=${packet.type}, payload=${packet.payload.size} bytes): ${e.message}", e)
            return emptyList()
        }
    }

    /**
     * Split an already-encoded outer packet frame (for example a BLE-padded `NOISE_ENCRYPTED`
     * frame) into unpadded `MessageType.FRAGMENT` wire frames that each fit within
     * [maxAttPayloadBytes].
     *
     * Returns `null` when [packet] is already a `FRAGMENT`, [encodedData] already fits, or
     * [maxAttPayloadBytes] is too small to carry a fragment header and chunk payload.
     */
    fun createFragmentsForLinkPayload(
        packet: BitchatPacket,
        encodedData: ByteArray,
        maxAttPayloadBytes: Int
    ): List<ByteArray>? {
        if (packet.type == MessageType.FRAGMENT.value) return null
        if (encodedData.size <= maxAttPayloadBytes) return null
        val fragmentPackets = buildLinkBoundedFragmentPackets(
            packet = packet,
            encodedData = encodedData,
            maxAttPayloadBytes = maxAttPayloadBytes,
            maxFragments = AppConstants.Fragmentation.MAX_REASSEMBLY_FRAGMENTS
        ) ?: return null
        val encodedFragments = ArrayList<ByteArray>(fragmentPackets.size)
        for (fragmentPacket in fragmentPackets) {
            val bytes = fragmentPacket.toBinaryData(padding = false) ?: return null
            if (bytes.size > maxAttPayloadBytes) {
                Log.w(
                    TAG,
                    "Encoded fragment size ${bytes.size} exceeded link ATT limit $maxAttPayloadBytes"
                )
                return null
            }
            encodedFragments += bytes
        }
        return encodedFragments
    }

    private fun buildLinkBoundedFragmentPackets(
        packet: BitchatPacket,
        encodedData: ByteArray,
        maxAttPayloadBytes: Int,
        maxFragments: Int
    ): List<BitchatPacket>? {
        if (packet.type == MessageType.FRAGMENT.value) return null
        val route = packet.route?.takeIf { it.isNotEmpty() }
        val hasRoute = route != null
        val outerVersion: UByte = if (hasRoute) 2u else 1u
        val headerSize = if (hasRoute) 16 else 14
        val senderSize = 8
        val recipientSize = if (packet.recipientID != null) 8 else 0
        val routeSize = if (route != null) 1 + route.size * 8 else 0
        val outerOverhead = headerSize + senderSize + recipientSize + routeSize + FragmentPayload.HEADER_SIZE
        val chunkSize = (maxAttPayloadBytes - outerOverhead).coerceAtMost(MAX_FRAGMENT_SIZE)
        if (chunkSize <= 0) {
            Log.w(
                TAG,
                "Link ATT payload limit $maxAttPayloadBytes too small for fragment overhead $outerOverhead"
            )
            return null
        }
        return try {
            val fragmentId = FragmentPayload.generateFragmentID()
            val payloads = splitFrameIntoFragments(
                frameBytes = encodedData,
                originalType = packet.type,
                fragmentId = fragmentId,
                chunkSize = chunkSize.toUInt()
            )
            if (payloads.isEmpty() || payloads.size > maxFragments) {
                Log.w(
                    TAG,
                    "Link-bounded fragment count ${payloads.size} exceeded limit $maxFragments"
                )
                return null
            }
            payloads.map { payload ->
                BitchatPacket(
                    version = outerVersion,
                    type = MessageType.FRAGMENT.value,
                    senderID = packet.senderID,
                    recipientID = packet.recipientID,
                    timestamp = packet.timestamp,
                    payload = encodeFragmentPayload(payload),
                    signature = null,
                    ttl = packet.ttl,
                    route = route,
                    isRsr = packet.isRsr,
                    isSyncReply = packet.isSyncReply
                )
            }
        } catch (e: WireException) {
            Log.w(
                TAG,
                "Link-bounded fragmentation rejected (type=${packet.type}, size=${encodedData.size}, limit=$maxAttPayloadBytes): ${e.message}"
            )
            null
        } catch (e: Exception) {
            Log.w(TAG, "Link-bounded fragmentation failed: ${e.message}")
            null
        }
    }

    /**
     * Handle incoming fragment via `bitchat-core`'s `FragmentReassembler`.
     * Completed packets are returned with `ttl = 0u` so callers do not re-relay them.
     */
    fun handleFragment(packet: BitchatPacket): BitchatPacket? {
        if (packet.payload.size < FragmentPayload.HEADER_SIZE) {
            Log.d(TAG, "Fragment packet too small: ${packet.payload.size}")
            return null
        }

        return try {
            synchronized(fragmentStateLock) {
                val hadStreams = reassembler.activeStreamCount() > 0UL
                val reassembled = reassembler.insertPacket(
                    outerPacket = BinaryProtocol.toCorePacket(packet),
                    nowMs = clockMs().coerceAtLeast(0L).toULong()
                )
                if (!hadStreams && reassembler.activeStreamCount() > 0UL) {
                    cleanupWakeup.trySend(Unit)
                }
                reassembled?.let { BinaryProtocol.fromCorePacket(it).copy(ttl = 0u.toUByte()) }
            }
        } catch (e: WireException) {
            Log.d(TAG, "Rejected fragment packet: ${e.message}")
            null
        } catch (e: Exception) {
            Log.e(TAG, "Failed to handle fragment: ${e.message}")
            null
        }
    }

    /**
     * Clean fragment sets that have either been idle past the 30s inactivity timeout
     * or exceeded the 5-minute hard assembly lifetime.
     */
    internal fun cleanupOldFragments() {
        synchronized(fragmentStateLock) {
            reassembler.pruneExpired(clockMs().coerceAtLeast(0L).toULong())
        }
    }

    /** Returns active incomplete fragment stream IDs (8 bytes each) for targeted TLV 0x06 resync. */
    fun activeFragmentIds(): List<ByteArray> = synchronized(fragmentStateLock) {
        reassembler.activeFragmentIds()
    }

    internal fun globalBufferedBytesForTesting(): Long = synchronized(fragmentStateLock) {
        reassembler.totalBufferedBytes().toLong()
    }

    /**
     * Get debug information - matches iOS debugging.
     */
    fun getDebugInfo(): String {
        synchronized(fragmentStateLock) {
            val streams = reassembler.activeStreamInfos()
            val buffered = reassembler.totalBufferedBytes().toLong()
            val nowMs = clockMs()
            return buildString {
                appendLine("=== Fragment Manager Debug Info (bitchat-core) ===")
                appendLine("Active Fragment Sets: ${streams.size}")
                appendLine("Fragment Size Threshold: $FRAGMENT_SIZE_THRESHOLD bytes")
                appendLine("Max Fragment Size: $MAX_FRAGMENT_SIZE bytes")
                appendLine("Global Buffered Bytes: $buffered")

                streams.forEach { info ->
                    val ageSeconds = (nowMs - info.createdAtMs.toLong()).coerceAtLeast(0L) / 1000L
                    appendLine(
                        "  - ${info.fragmentId.toHexString()}: ${info.received}/${info.total} fragments, " +
                            "bytes=${info.payloadBytes}, type: ${info.originalType}, age: ${ageSeconds}s"
                    )
                }
            }
        }
    }

    /**
     * Demand-driven cleanup of old fragments: suspends with zero wakeups while idle.
     */
    private fun startPeriodicCleanup() {
        managerScope.launch {
            while (isActive) {
                val isEmpty = synchronized(fragmentStateLock) {
                    reassembler.activeStreamCount() == 0UL
                }
                if (isEmpty) {
                    cleanupWakeup.receive()
                    continue
                }
                delay(CLEANUP_INTERVAL)
                cleanupOldFragments()
            }
        }
    }

    /**
     * Clear all fragments.
     */
    fun clearAllFragments() {
        synchronized(fragmentStateLock) {
            reassembler.clear()
        }
    }

    /**
     * Shutdown the manager.
     */
    fun shutdown() {
        managerScope.cancel()
        clearAllFragments()
    }
}
