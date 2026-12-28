package com.bitchat.android.groups

import com.bitchat.core.CrewCardinal as CoreCrewCardinal
import com.bitchat.core.CrewMemberPin as CoreCrewMemberPin
import com.bitchat.core.CrewRadarState as CoreCrewRadarState
import com.bitchat.core.CrewShare as CoreCrewShare
import com.bitchat.core.CrewShareDuration as CoreCrewShareDuration
import com.bitchat.core.CrewTimedCheckIn as CoreCrewTimedCheckIn
import com.bitchat.core.CrewTimedLocation as CoreCrewTimedLocation
import com.bitchat.core.crewRelativeVector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** Something a member sent at [sentAtMs], shown until [expiresAtMs]. */
data class CrewTimed<out T>(val value: T, val sentAtMs: Long, val expiresAtMs: Long) {
    fun isLiveAt(nowMs: Long): Boolean = expiresAtMs > nowMs
}

/** The latest Crew Mode pin and check-in of one member, each kept until it expires. */
data class CrewMemberPin(
    val fingerprint: String,
    val nickname: String,
    val location: CrewTimed<CrewLocationBeacon>?,
    val checkIn: CrewTimed<CrewCheckInPayload>?,
    val updatedAtMs: Long
) {
    val batteryPercent: Int?
        get() = location?.value?.batteryPercent ?: checkIn?.value?.batteryPercent

    /** A copy without what expired by [nowMs], or null once nothing is left. */
    fun pruned(nowMs: Long): CrewMemberPin? {
        val liveLocation = location?.takeIf { it.isLiveAt(nowMs) }
        val liveCheckIn = checkIn?.takeIf { it.isLiveAt(nowMs) }
        return when {
            liveLocation == null && liveCheckIn == null -> null
            liveLocation === location && liveCheckIn === checkIn -> this
            else -> copy(location = liveLocation, checkIn = liveCheckIn)
        }
    }

    internal fun toCore(): CoreCrewMemberPin = CoreCrewMemberPin(
        fingerprint = fingerprint,
        nickname = nickname,
        location = location?.let {
            CoreCrewTimedLocation(it.value.toCore(), it.sentAtMs, it.expiresAtMs)
        },
        checkIn = checkIn?.let {
            CoreCrewTimedCheckIn(it.value.toCore(), it.sentAtMs, it.expiresAtMs)
        },
        updatedAtMs = updatedAtMs
    )

    companion object {
        internal fun fromCore(core: CoreCrewMemberPin): CrewMemberPin = CrewMemberPin(
            fingerprint = core.fingerprint,
            nickname = core.nickname,
            location = core.location?.let {
                CrewTimed(CrewLocationBeacon.fromCore(it.value), it.sentAtMs, it.expiresAtMs)
            },
            checkIn = core.checkIn?.let {
                CrewTimed(CrewCheckInPayload.fromCore(it.value), it.sentAtMs, it.expiresAtMs)
            },
            updatedAtMs = core.updatedAtMs
        )
    }
}

/** Pins of one group by member fingerprint. */
typealias CrewGroupPins = Map<String, CrewMemberPin>

/**
 * Crew Mode pins and check-ins of the members of each group, by conversation ID and fingerprint.
 *
 * State reduction, independent out-of-order location/check-in merging, expiry pruning, and live
 * location sharing windows delegate to `bitchat-core`; Android owns [StateFlow] publishing and
 * the coroutine expiry watchdog.
 *
 * Safe to use from any thread.
 */
class CrewRadarStore(
    private val scope: CoroutineScope,
    private val clock: () -> Long = System::currentTimeMillis
) {
    private val _pins = MutableStateFlow<Map<String, CrewGroupPins>>(emptyMap())
    /** Active pins by conversation ID. */
    val pins: StateFlow<Map<String, CrewGroupPins>> = _pins.asStateFlow()

    private val _sharing = MutableStateFlow<Map<String, CrewShare>>(emptyMap())
    /** Conversations in which this device shares its live location, and until when. */
    val sharing: StateFlow<Map<String, CrewShare>> = _sharing.asStateFlow()

    private val lock = Any()
    private val core = CoreCrewRadarState()
    private var expiryJob: Job? = null
    private var expiryAtMs = Long.MAX_VALUE

    /**
     * Keeps a member's pin or check-in sent at [timestampMs]. A newer one of either kind replaces
     * the older, and an older one never overwrites what is newer.
     *
     * Returns whether [telemetry] has a check-in that is now the member's latest: false for one
     * that expired, or that a newer one overtook on the way here.
     */
    fun record(
        conversationID: String,
        fingerprint: String,
        nickname: String,
        telemetry: CrewTelemetry,
        timestampMs: Long
    ): Boolean {
        val nowMs = clock()
        return synchronized(lock) {
            val outcome = core.recordWithOutcome(
                conversationId = conversationID,
                fingerprint = fingerprint,
                nickname = nickname,
                location = telemetry.location?.toCore(),
                checkIn = telemetry.checkIn?.toCore(),
                timestampMs = timestampMs,
                nowMs = nowMs
            )
            if (outcome.changed) {
                publishPinsLocked()
                scheduleExpiryLocked()
            }
            outcome.isLatestLiveCheckIn
        }
    }

    /** Whether we share our location with the group now; a share past its end no longer counts. */
    fun isSharing(conversationID: String): Boolean =
        synchronized(lock) { core.isSharing(conversationID, clock()) }

    /** Shares our location with the group for [duration], from now. */
    fun startSharing(conversationID: String, duration: CrewShareDuration) {
        synchronized(lock) {
            core.startSharing(conversationID, duration.toCore(), clock())
            publishSharingLocked()
        }
    }

    fun stopSharing(conversationID: String) {
        synchronized(lock) {
            if (core.stopSharing(conversationID)) {
                publishSharingLocked()
            }
        }
    }

    /** Atomically ends live location sharing in all groups. */
    fun stopAllSharing() {
        synchronized(lock) {
            if (core.stopAllSharing()) {
                publishSharingLocked()
            }
        }
    }

    /** Ends the shares whose time is up. */
    fun endExpiredShares() {
        synchronized(lock) {
            if (core.endExpiredShares(clock())) {
                publishSharingLocked()
            }
        }
    }

    /** Forgets members who are no longer in the group. */
    fun retainMembers(conversationID: String, fingerprints: Set<String>) {
        synchronized(lock) {
            if (core.retainMembers(conversationID, fingerprints.toList())) {
                publishPinsLocked()
            }
            scheduleExpiryLocked()
        }
    }

    /** Forgets a group that was left or that we were removed from. */
    fun removeGroup(conversationID: String) {
        synchronized(lock) {
            if (core.removeGroup(conversationID)) {
                publishPinsLocked()
                publishSharingLocked()
            }
            scheduleExpiryLocked()
        }
    }

    fun wipe() {
        synchronized(lock) {
            expiryJob?.cancel()
            expiryJob = null
            expiryAtMs = Long.MAX_VALUE
            core.wipe()
            _pins.value = emptyMap()
            _sharing.value = emptyMap()
        }
    }

    /** Drops what has expired. The timer calls this; tests may too. */
    fun pruneExpired() {
        synchronized(lock) {
            if (core.pruneExpired(clock())) {
                publishPinsLocked()
            }
            scheduleExpiryLocked()
        }
    }

    private fun publishPinsLocked() {
        val snapshots = core.allPins()
        if (snapshots.isEmpty()) {
            _pins.value = emptyMap()
            return
        }
        val mapped = LinkedHashMap<String, CrewGroupPins>(snapshots.size)
        for (group in snapshots) {
            val pinsByFp = LinkedHashMap<String, CrewMemberPin>(group.pins.size)
            for (pin in group.pins) {
                pinsByFp[pin.fingerprint] = CrewMemberPin.fromCore(pin)
            }
            mapped[group.conversationId] = pinsByFp
        }
        _pins.value = mapped
    }

    private fun publishSharingLocked() {
        val entries = core.activeShares()
        if (entries.isEmpty()) {
            _sharing.value = emptyMap()
            return
        }
        val mapped = LinkedHashMap<String, CrewShare>(entries.size)
        for (entry in entries) {
            mapped[entry.conversationId] = CrewShare.fromCore(entry.share)
        }
        _sharing.value = mapped
    }

    /** Wakes up at the earliest expiry. Must hold [lock]. */
    private fun scheduleExpiryLocked() {
        val nextMs = core.nextExpiryMs()
        if (nextMs == null) {
            expiryJob?.cancel()
            expiryJob = null
            expiryAtMs = Long.MAX_VALUE
            return
        }
        if (expiryJob?.isActive == true && expiryAtMs <= nextMs) return
        expiryJob?.cancel()
        expiryAtMs = nextMs
        expiryJob = scope.launch {
            // In steps, because a delay stands still while the phone sleeps and the clock does not.
            delay((nextMs - clock()).coerceIn(0, MAX_EXPIRY_WAIT_MS))
            synchronized(lock) {
                if (expiryAtMs == nextMs) {
                    expiryJob = null
                    expiryAtMs = Long.MAX_VALUE
                }
            }
            pruneExpired()
        }
    }

    companion object {
        /** How long a check-in is shown, as on iOS. */
        const val CHECK_IN_TTL_MS = 30 * 60 * 1000L

        private const val MAX_EXPIRY_WAIT_MS = 30_000L

        /** The pins of a group, the most recently updated first. */
        fun byRecency(group: CrewGroupPins?): List<CrewMemberPin> =
            group.orEmpty().values.sortedByDescending { it.updatedAtMs }

        /** Whether anyone but us shares where they are. */
        fun isSomeoneElseLocated(group: CrewGroupPins?, myFingerprint: String?): Boolean =
            group.orEmpty().values.any {
                it.location != null && !it.fingerprint.equals(myFingerprint, ignoreCase = true)
            }

        /** Everyone of [pins] but us who asked for help and still does, the latest first. */
        fun urgent(pins: Collection<CrewMemberPin>, myFingerprint: String): List<CrewMemberPin> =
            pins.filter {
                !it.fingerprint.equals(myFingerprint, ignoreCase = true) &&
                    it.checkIn?.value?.status?.isUrgent == true
            }.sortedByDescending { it.checkIn?.sentAtMs }
    }
}

/** Sharing our live location with one group, until [untilMs] or, when null, until stopped. */
data class CrewShare(val duration: CrewShareDuration, val untilMs: Long?) {
    fun isActiveAt(nowMs: Long): Boolean = untilMs == null || untilMs > nowMs

    companion object {
        internal fun fromCore(core: CoreCrewShare): CrewShare = CrewShare(
            duration = CrewShareDuration.fromCore(core.duration),
            untilMs = core.untilMs
        )
    }
}

/** For how long the user shares their live location. */
enum class CrewShareDuration(val durationMs: Long?) {
    ONE_HOUR(60 * 60_000L),
    THREE_HOURS(3 * 60 * 60_000L),
    EIGHT_HOURS(8 * 60 * 60_000L),
    /** As long as the crew is out: until the user stops, leaves the group or the app stops. */
    UNTIL_STOPPED(null);

    internal fun toCore(): CoreCrewShareDuration = when (this) {
        ONE_HOUR -> CoreCrewShareDuration.ONE_HOUR
        THREE_HOURS -> CoreCrewShareDuration.THREE_HOURS
        EIGHT_HOURS -> CoreCrewShareDuration.EIGHT_HOURS
        UNTIL_STOPPED -> CoreCrewShareDuration.UNTIL_STOPPED
    }

    companion object {
        val DEFAULT = ONE_HOUR

        internal fun fromCore(core: CoreCrewShareDuration): CrewShareDuration = when (core) {
            CoreCrewShareDuration.ONE_HOUR -> ONE_HOUR
            CoreCrewShareDuration.THREE_HOURS -> THREE_HOURS
            CoreCrewShareDuration.EIGHT_HOURS -> EIGHT_HOURS
            CoreCrewShareDuration.UNTIL_STOPPED -> UNTIL_STOPPED
        }
    }
}

/** Eight compass directions, for describing where a member is. */
enum class CrewCardinal { N, NE, E, SE, S, SW, W, NW }

/** Where a member is, seen from us. */
data class CrewRelativeVector(
    val distanceMeters: Double,
    /** True bearing from us to them, `0 until 360` degrees. */
    val bearingDegrees: Double,
    val cardinal: CrewCardinal
)

/** Offline great-circle math for the radar, delegated to `bitchat-core`. */
object CrewGeo {
    fun relativeVector(
        fromLatitude: Double,
        fromLongitude: Double,
        toLatitude: Double,
        toLongitude: Double
    ): CrewRelativeVector {
        val core = crewRelativeVector(fromLatitude, fromLongitude, toLatitude, toLongitude)
        val cardinal = when (core.cardinal) {
            CoreCrewCardinal.N -> CrewCardinal.N
            CoreCrewCardinal.NE -> CrewCardinal.NE
            CoreCrewCardinal.E -> CrewCardinal.E
            CoreCrewCardinal.SE -> CrewCardinal.SE
            CoreCrewCardinal.S -> CrewCardinal.S
            CoreCrewCardinal.SW -> CrewCardinal.SW
            CoreCrewCardinal.W -> CrewCardinal.W
            CoreCrewCardinal.NW -> CrewCardinal.NW
        }
        return CrewRelativeVector(core.distanceMeters, core.bearingDegrees, cardinal)
    }

    fun relativeVector(from: CrewLocationBeacon, to: CrewLocationBeacon): CrewRelativeVector =
        relativeVector(from.latitude, from.longitude, to.latitude, to.longitude)
}
