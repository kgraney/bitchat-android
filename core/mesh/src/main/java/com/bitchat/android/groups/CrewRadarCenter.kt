package com.bitchat.android.groups

import com.bitchat.core.CrewRadarCenterFfi
import com.bitchat.core.crewChooseRadarCenter

/** What the crew radar is centred on, and so what its distances are measured from. */
sealed interface CrewRadarCenter {
    val latitude: Double
    val longitude: Double

    /** The way from here to [location]. */
    fun vectorTo(location: CrewLocationBeacon): CrewRelativeVector =
        CrewGeo.relativeVector(latitude, longitude, location.latitude, location.longitude)

    /**
     * Us: our own last pin while we share, otherwise our position read on this device only
     * ([isShared] false), which is never sent.
     */
    data class Self(val location: CrewLocationBeacon, val isShared: Boolean) : CrewRadarCenter {
        override val latitude get() = location.latitude
        override val longitude get() = location.longitude
    }

    /** A member, while we have no position of our own. */
    data class Member(val pin: CrewMemberPin, val location: CrewLocationBeacon) : CrewRadarCenter {
        override val latitude get() = location.latitude
        override val longitude get() = location.longitude
    }

    /** The middle of the located members, while we have no position of our own. */
    data class Middle(override val latitude: Double, override val longitude: Double) : CrewRadarCenter

    companion object {
        /**
         * Our own pin first, then our position on this device. Without either: whoever asked
         * for help, SOS before Need help and then the latest; otherwise a lone located member,
         * or the middle of all of them. Null when no one is located.
         *
         * Selection priority and spherical centroid math are delegated to `bitchat-core`.
         */
        fun choose(
            myFingerprint: String,
            pins: List<CrewMemberPin>,
            localPosition: CrewLocationBeacon?
        ): CrewRadarCenter? {
            val chosen = crewChooseRadarCenter(
                myFingerprint = myFingerprint,
                pins = pins.map { it.toCore() },
                localPosition = localPosition?.toCore()
            ) ?: return null
            return when (chosen) {
                is CrewRadarCenterFfi.SelfPin -> Self(
                    location = CrewLocationBeacon.fromCore(chosen.location),
                    isShared = chosen.isShared
                )
                is CrewRadarCenterFfi.Member -> {
                    val memberPin = pins.firstOrNull { it.fingerprint == chosen.fingerprint }
                        ?: return null
                    Member(memberPin, CrewLocationBeacon.fromCore(chosen.location))
                }
                is CrewRadarCenterFfi.Middle -> Middle(chosen.latitude, chosen.longitude)
            }
        }
    }
}
