package com.bitchat.android.groups

import com.bitchat.core.CrewCheckInPayload as CoreCrewCheckInPayload
import com.bitchat.core.CrewCheckInStatus as CoreCrewCheckInStatus
import com.bitchat.core.CrewLocationBeacon as CoreCrewLocationBeacon
import com.bitchat.core.CrewTelemetry as CoreCrewTelemetry
import com.bitchat.core.crewCheckinDecode
import com.bitchat.core.crewCheckinEncode
import com.bitchat.core.crewCheckinFallbackText
import com.bitchat.core.crewLocationDecode
import com.bitchat.core.crewLocationEncode
import com.bitchat.core.crewLocationFromDegrees

/**
 * A Crew Mode location pin: field `0x0A` inside an encrypted group message, 15 bytes on the wire.
 * Delegated to `bitchat-core` for exact iOS/Android parity.
 */
data class CrewLocationBeacon(
    val latitudeMicrodegrees: Int,
    val longitudeMicrodegrees: Int,
    /** Radius of the fix in meters, `0..65535`. */
    val accuracyMeters: Int,
    /** Compass heading in degrees, `0..359`, or null when unknown. */
    val headingDegrees: Int?,
    /** Battery charge in percent, `0..100`, or null when unknown. */
    val batteryPercent: Int?,
    /** How long receivers keep the pin, at least [MIN_TTL_SECONDS]. */
    val ttlSeconds: Int
) {
    val latitude: Double get() = latitudeMicrodegrees / MICRODEGREES
    val longitude: Double get() = longitudeMicrodegrees / MICRODEGREES

    internal fun toCore(): CoreCrewLocationBeacon = CoreCrewLocationBeacon(
        latitudeMicrodegrees = latitudeMicrodegrees,
        longitudeMicrodegrees = longitudeMicrodegrees,
        accuracyMeters = accuracyMeters.coerceIn(0, MAX_UINT16).toUShort(),
        headingDegrees = headingDegrees?.mod(360)?.toUShort(),
        batteryPercent = batteryPercent?.coerceIn(0, 100)?.toUByte(),
        ttlSeconds = ttlSeconds.coerceIn(0, MAX_UINT16).toUShort()
    )

    fun encode(): ByteArray = crewLocationEncode(toCore())

    companion object {
        const val WIRE_SIZE = 15
        const val DEFAULT_TTL_SECONDS = 1800
        const val MIN_TTL_SECONDS = 60
        private const val MAX_UINT16 = 0xFFFF
        private const val MICRODEGREES = 1_000_000.0

        internal fun fromCore(core: CoreCrewLocationBeacon): CrewLocationBeacon = CrewLocationBeacon(
            latitudeMicrodegrees = core.latitudeMicrodegrees,
            longitudeMicrodegrees = core.longitudeMicrodegrees,
            accuracyMeters = core.accuracyMeters.toInt(),
            headingDegrees = core.headingDegrees?.toInt(),
            batteryPercent = core.batteryPercent?.toInt(),
            ttlSeconds = core.ttlSeconds.toInt()
        )

        /**
         * A pin for a fix, with every value brought into range the way iOS does it. Returns null
         * for coordinates that are not numbers.
         */
        fun of(
            latitude: Double,
            longitude: Double,
            accuracyMeters: Int = 15,
            headingDegrees: Int? = null,
            batteryPercent: Int? = null,
            ttlSeconds: Int = DEFAULT_TTL_SECONDS
        ): CrewLocationBeacon? = crewLocationFromDegrees(
            latitude = latitude,
            longitude = longitude,
            accuracyMeters = accuracyMeters,
            headingDegrees = headingDegrees,
            batteryPercent = batteryPercent,
            ttlSeconds = ttlSeconds
        )?.let(::fromCore)

        /** Null unless [data] is exactly one pin with coordinates on the globe. */
        fun decode(data: ByteArray): CrewLocationBeacon? =
            crewLocationDecode(data)?.let(::fromCore)
    }
}

/** A Crew Mode check-in. The wire values are shared with iOS via `bitchat-core`. */
enum class CrewCheckInStatus(val wireValue: Int, val emoji: String) {
    SAFE(0, "✅"),
    MOVING(1, "🚶"),
    AT_MEETUP(2, "📍"),
    NEED_HELP(3, "⚠️"),
    SOS(4, "🆘");

    /** Urgent check-ins are confirmed before they go out. */
    val isUrgent: Boolean get() = this == NEED_HELP || this == SOS

    internal fun toCore(): CoreCrewCheckInStatus = when (this) {
        SAFE -> CoreCrewCheckInStatus.SAFE
        MOVING -> CoreCrewCheckInStatus.MOVING
        AT_MEETUP -> CoreCrewCheckInStatus.AT_MEETUP
        NEED_HELP -> CoreCrewCheckInStatus.NEED_HELP
        SOS -> CoreCrewCheckInStatus.SOS
    }

    /** Fallback English text shared with iOS for clients without Crew Mode. */
    fun fallbackText(batteryPercent: Int?): String =
        crewCheckinFallbackText(toCore(), batteryPercent?.coerceIn(0, 100)?.toUByte())

    companion object {
        private val BATTERY_SUFFIX = Regex(" · \\d{1,3}%$")

        fun fromWire(value: Int): CrewCheckInStatus? = entries.firstOrNull { it.wireValue == value }

        /** The check-in that [text] is the [fallbackText] of, or null for any other text. */
        fun ofFallbackText(text: String): CrewCheckInStatus? {
            val withoutBattery = text.replace(BATTERY_SUFFIX, "")
            return entries.firstOrNull { it.fallbackText(null) == withoutBattery }
        }

        internal fun fromCore(core: CoreCrewCheckInStatus): CrewCheckInStatus = when (core) {
            CoreCrewCheckInStatus.SAFE -> SAFE
            CoreCrewCheckInStatus.MOVING -> MOVING
            CoreCrewCheckInStatus.AT_MEETUP -> AT_MEETUP
            CoreCrewCheckInStatus.NEED_HELP -> NEED_HELP
            CoreCrewCheckInStatus.SOS -> SOS
        }
    }
}

/** Field `0x0B` inside an encrypted group message: status and battery, 2 bytes on the wire. */
data class CrewCheckInPayload(
    val status: CrewCheckInStatus,
    /** Battery charge in percent, `0..100`, or null when unknown. */
    val batteryPercent: Int? = null
) {
    internal fun toCore(): CoreCrewCheckInPayload = CoreCrewCheckInPayload(
        status = status.toCore(),
        batteryPercent = batteryPercent?.coerceIn(0, 100)?.toUByte()
    )

    fun encode(): ByteArray = crewCheckinEncode(toCore())

    companion object {
        const val WIRE_SIZE = 2

        internal fun fromCore(core: CoreCrewCheckInPayload): CrewCheckInPayload = CrewCheckInPayload(
            status = CrewCheckInStatus.fromCore(core.status),
            batteryPercent = core.batteryPercent?.toInt()
        )

        fun decode(data: ByteArray): CrewCheckInPayload? =
            crewCheckinDecode(data)?.let(::fromCore)
    }
}

/** What a group message carries for Crew Mode: a pin, a check-in, or both. Never neither. */
data class CrewTelemetry(
    val location: CrewLocationBeacon?,
    val checkIn: CrewCheckInPayload?
) {
    init {
        require(location != null || checkIn != null) { "Crew telemetry needs a pin or a check-in" }
    }

    internal fun toCore(): CoreCrewTelemetry = CoreCrewTelemetry(
        location = location?.toCore(),
        checkIn = checkIn?.toCore()
    )

    companion object {
        /** The telemetry for [location] and [checkIn], or null when both are absent. */
        fun of(location: CrewLocationBeacon?, checkIn: CrewCheckInPayload?): CrewTelemetry? =
            if (location == null && checkIn == null) null else CrewTelemetry(location, checkIn)

        internal fun fromCore(core: CoreCrewTelemetry): CrewTelemetry? = of(
            core.location?.let(CrewLocationBeacon::fromCore),
            core.checkIn?.let(CrewCheckInPayload::fromCore)
        )
    }
}
