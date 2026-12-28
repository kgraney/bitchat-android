package com.bitchat.android.model

import com.bitchat.core.NostrCarrierDirection as CoreNostrCarrierDirection
import com.bitchat.core.NostrCarrierPacket as CoreNostrCarrierPacket
import com.bitchat.core.WireException
import com.bitchat.core.decodeNostrCarrierPacket
import com.bitchat.core.encodeNostrCarrierPacket
import com.bitchat.core.nostrCarrierHasValidGeohash

/**
 * Wire payload for `MessageType.NOSTR_CARRIER` (`0x28`): a complete, locally signed Nostr event
 * ferried over the mesh between a mesh-only peer and an internet gateway or bridge peer.
 *
 * Delegated to `bitchat-core` for byte-for-byte iOS/Android parity.
 */
class NostrCarrierPacket private constructor(
    val direction: Direction,
    val geohash: String,
    val eventJson: ByteArray
) {
    enum class Direction(val value: Int) {
        /** Mesh-only peer -> gateway peer (directed): publish a geohash channel event to relays. */
        TO_GATEWAY(0x01),

        /** Gateway peer -> mesh (broadcast): rebroadcast an inbound relay event onto the mesh. */
        FROM_GATEWAY(0x02),

        /** Mesh-only peer -> bridge peer (directed): publish a bridge rendezvous event to relays. */
        TO_BRIDGE(0x03),

        /** Bridge peer -> mesh (broadcast): rebroadcast a remote rendezvous event onto the mesh. */
        FROM_BRIDGE(0x04);

        val isDirected: Boolean
            get() = this == TO_GATEWAY || this == TO_BRIDGE

        val isBridge: Boolean
            get() = this == TO_BRIDGE || this == FROM_BRIDGE

        internal fun toCore(): CoreNostrCarrierDirection = when (this) {
            TO_GATEWAY -> CoreNostrCarrierDirection.TO_GATEWAY
            FROM_GATEWAY -> CoreNostrCarrierDirection.FROM_GATEWAY
            TO_BRIDGE -> CoreNostrCarrierDirection.TO_BRIDGE
            FROM_BRIDGE -> CoreNostrCarrierDirection.FROM_BRIDGE
        }

        companion object {
            fun fromValue(value: Int): Direction? = entries.firstOrNull { it.value == value }

            internal fun fromCore(direction: CoreNostrCarrierDirection): Direction = when (direction) {
                CoreNostrCarrierDirection.TO_GATEWAY -> TO_GATEWAY
                CoreNostrCarrierDirection.FROM_GATEWAY -> FROM_GATEWAY
                CoreNostrCarrierDirection.TO_BRIDGE -> TO_BRIDGE
                CoreNostrCarrierDirection.FROM_BRIDGE -> FROM_BRIDGE
            }
        }
    }

    private fun toCore(): CoreNostrCarrierPacket = CoreNostrCarrierPacket(
        direction = direction.toCore(),
        geohash = geohash,
        eventJson = eventJson
    )

    /**
     * Validates that [geohash] matches the wire contract: 1..12 lowercase base32 characters, and
     * exact precision-6 for bridge directions (`TO_BRIDGE` / `FROM_BRIDGE`).
     */
    fun hasValidGeohash(): Boolean = nostrCarrierHasValidGeohash(toCore())

    fun encode(): ByteArray = encodeNostrCarrierPacket(toCore())

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is NostrCarrierPacket &&
                direction == other.direction &&
                geohash == other.geohash &&
                eventJson.contentEquals(other.eventJson)
            )

    override fun hashCode(): Int {
        var result = direction.hashCode()
        result = 31 * result + geohash.hashCode()
        result = 31 * result + eventJson.contentHashCode()
        return result
    }

    override fun toString(): String =
        "NostrCarrierPacket(direction=$direction, geohash='$geohash', eventJsonBytes=${eventJson.size})"

    companion object {
        const val MAX_EVENT_JSON_BYTES = 16 * 1024
        const val MAX_GEOHASH_LENGTH = 12

        fun create(
            direction: Direction,
            geohash: String,
            eventJson: ByteArray
        ): NostrCarrierPacket? {
            val geohashBytes = geohash.toByteArray(Charsets.UTF_8)
            if (geohashBytes.isEmpty() || geohashBytes.size > MAX_GEOHASH_LENGTH) return null
            if (eventJson.isEmpty() || eventJson.size > MAX_EVENT_JSON_BYTES) return null
            return NostrCarrierPacket(direction, geohash, eventJson.copyOf())
        }

        fun decode(data: ByteArray): NostrCarrierPacket? = try {
            val core = decodeNostrCarrierPacket(data)
            NostrCarrierPacket(
                direction = Direction.fromCore(core.direction),
                geohash = core.geohash,
                eventJson = core.eventJson
            )
        } catch (_: WireException) {
            null
        }
    }
}
