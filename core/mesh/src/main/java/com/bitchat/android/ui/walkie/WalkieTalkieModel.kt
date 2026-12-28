package com.bitchat.android.ui.walkie

import com.bitchat.android.features.voice.LiveTalker
import com.bitchat.android.features.voice.LiveVoiceScope
import com.bitchat.android.features.voice.LiveVoiceTransport
import com.bitchat.core.LiveVoiceScopeFfi
import com.bitchat.core.WalkieGroupChannelFfi
import com.bitchat.core.WalkiePeerNicknameFfi
import com.bitchat.core.WalkieReadinessFfi
import com.bitchat.core.WalkieTalkerFfi
import com.bitchat.core.WalkieTargetFfi
import com.bitchat.core.WalkieVoiceTransportFfi
import com.bitchat.core.walkieChannels
import com.bitchat.core.walkieClockLabel
import com.bitchat.core.walkieIsCancelGesture
import com.bitchat.core.walkieIsCancelGestureOffKey
import com.bitchat.core.walkieIsNearLimit
import com.bitchat.core.walkieMicLevel
import com.bitchat.core.walkieNearestStation
import com.bitchat.core.walkieProgress
import com.bitchat.core.walkieReadiness
import com.bitchat.core.walkieTalkerFor
import com.bitchat.core.walkieTargetChannelKey

/** The conversation a walkie-talkie session talks into. It never changes while the screen is open. */
sealed interface WalkieTarget {
    /** Conversation ID of a direct message or private group, or null for the public `#mesh` channel. */
    val peerIDOrNull: String?

    data object PublicMesh : WalkieTarget {
        override val peerIDOrNull: String? = null
    }

    data class Direct(
        /** The conversation ID the voice note is sent to. */
        val peerID: String,
        /** The mesh peer ID live bursts from this person arrive under. */
        val meshPeerID: String,
        val displayName: String
    ) : WalkieTarget {
        override val peerIDOrNull: String = peerID
    }

    /** A private group: live to the members in range, and a voice note for all of them. */
    data class Group(val conversationID: String, val name: String) : WalkieTarget {
        override val peerIDOrNull: String = conversationID
    }
}

private fun WalkieTarget.toCore(): WalkieTargetFfi = when (this) {
    WalkieTarget.PublicMesh -> WalkieTargetFfi.PublicMesh
    is WalkieTarget.Direct -> WalkieTargetFfi.Direct(
        peerId = peerID,
        meshPeerId = meshPeerID,
        displayName = displayName
    )
    is WalkieTarget.Group -> WalkieTargetFfi.Group(
        conversationId = conversationID,
        name = name
    )
}

private fun WalkieTargetFfi.toAndroid(): WalkieTarget = when (this) {
    WalkieTargetFfi.PublicMesh -> WalkieTarget.PublicMesh
    is WalkieTargetFfi.Direct -> WalkieTarget.Direct(
        peerID = peerId,
        meshPeerID = meshPeerId,
        displayName = displayName
    )
    is WalkieTargetFfi.Group -> WalkieTarget.Group(
        conversationID = conversationId,
        name = name
    )
}

/**
 * A stable identity for a channel, so the phone's tuner can stay on it while the list around it
 * changes (people arrive and leave, nicknames change).
 */
val WalkieTarget.channelKey: String
    get() = walkieTargetChannelKey(toCore())

/** What a hold on the pad will do right now, before anyone presses it. */
enum class WalkieReadiness {
    /** Audio streams to listeners as it is spoken; a voice note follows on release. */
    LIVE,

    /** No BLE peers are in range, so the hold streams as an internet walkie clip on release. */
    INTERNET,

    /** Live voice is unavailable on this route, so a hold records a voice note. */
    VOICE_NOTE,

    /** The user switched live push-to-talk off in settings; a hold records a voice note. */
    LIVE_OFF
}

/** Pure rules behind the walkie-talkie screen, delegated to `bitchat-core`. */
object WalkieTalkieRules {
    /** Longest single transmission. Matches a radio's "keep it short" etiquette, well under iOS's cap. */
    const val MAX_TRANSMISSION_MS = 60_000L

    /** Shorter holds are discarded rather than sent; the live capture applies the same floor. */
    const val MIN_TRANSMISSION_MS = 600L

    /** Audio kept after release so the last syllable is not clipped. */
    const val RELEASE_TAIL_MS = 300L

    /** The final stretch in which the progress ring warns that the cap is near. */
    const val WARNING_WINDOW_MS = 10_000L

    @JvmOverloads
    fun readiness(
        liveVoiceEnabled: Boolean,
        canStreamLive: Boolean,
        canReachInternet: Boolean = false
    ): WalkieReadiness = when (walkieReadiness(liveVoiceEnabled, canStreamLive, canReachInternet)) {
        WalkieReadinessFfi.LIVE -> WalkieReadiness.LIVE
        WalkieReadinessFfi.INTERNET -> WalkieReadiness.INTERNET
        WalkieReadinessFfi.VOICE_NOTE -> WalkieReadiness.VOICE_NOTE
        WalkieReadinessFfi.LIVE_OFF -> WalkieReadiness.LIVE_OFF
    }

    /** The person currently talking into [target], if any. The newest talker wins. */
    fun talkerFor(target: WalkieTarget, talkers: List<LiveTalker>): LiveTalker? =
        walkieTalkerFor(
            target = target.toCore(),
            talkers = talkers.map { t ->
                WalkieTalkerFfi(
                    peerId = t.peerID,
                    nickname = t.nickname,
                    scope = when (t.scope) {
                        LiveVoiceScope.DIRECT_MESSAGE -> LiveVoiceScopeFfi.DirectMessage
                        LiveVoiceScope.PUBLIC_MESH -> LiveVoiceScopeFfi.PublicMesh
                        LiveVoiceScope.GROUP -> LiveVoiceScopeFfi.Group(
                            conversationId = t.groupConversationID.orEmpty()
                        )
                    },
                    transport = when (t.transport) {
                        LiveVoiceTransport.MESH -> WalkieVoiceTransportFfi.MESH
                        LiveVoiceTransport.INTERNET -> WalkieVoiceTransportFfi.INTERNET
                    }
                )
            }
        )?.let { matched ->
            LiveTalker(
                peerID = matched.peerId,
                nickname = matched.nickname,
                scope = when (matched.scope) {
                    LiveVoiceScopeFfi.DirectMessage -> LiveVoiceScope.DIRECT_MESSAGE
                    LiveVoiceScopeFfi.PublicMesh -> LiveVoiceScope.PUBLIC_MESH
                    is LiveVoiceScopeFfi.Group -> LiveVoiceScope.GROUP
                },
                groupConversationID = (matched.scope as? LiveVoiceScopeFfi.Group)?.conversationId,
                transport = when (matched.transport) {
                    WalkieVoiceTransportFfi.MESH -> LiveVoiceTransport.MESH
                    WalkieVoiceTransportFfi.INTERNET -> LiveVoiceTransport.INTERNET
                }
            )
        }

    /**
     * Maps a raw 16-bit peak amplitude to 0..1 on a log scale, so quiet speech still moves the
     * meter while shouting does not pin it.
     */
    fun micLevel(peakAmplitude: Int): Float = walkieMicLevel(peakAmplitude)

    /** True once the finger has travelled far enough from the pad's centre to mean "cancel". */
    fun isCancelGesture(distanceFromCenterPx: Float, padRadiusPx: Float): Boolean =
        walkieIsCancelGesture(distanceFromCenterPx, padRadiusPx)

    /** Fraction of the transmission budget used, for the progress ring. */
    fun progress(elapsedMs: Long): Float = walkieProgress(elapsedMs)

    fun isNearLimit(elapsedMs: Long): Boolean = walkieIsNearLimit(elapsedMs)

    /** `m:ss`, the way a radio's display would show it. */
    fun clockLabel(elapsedMs: Long): String = walkieClockLabel(elapsedMs)

    /**
     * True once the finger has left a rectangular talk key by more than [slopPx] on any side.
     */
    fun isCancelGestureOffKey(
        x: Float,
        y: Float,
        width: Float,
        height: Float,
        slopPx: Float
    ): Boolean = walkieIsCancelGestureOffKey(x, y, width, height, slopPx)

    /**
     * Every channel the tuner offers, in a fixed order so stations never jump under the needle:
     * `#mesh` first, then the private [groups], then one DM per connected mesh peer, each
     * alphabetically. The [selected] channel is always kept.
     */
    fun channels(
        selected: WalkieTarget,
        connectedPeerIDs: List<String>,
        myPeerID: String,
        nicknames: Map<String, String>,
        groups: List<WalkieTarget.Group> = emptyList()
    ): List<WalkieTarget> = walkieChannels(
        selected = selected.toCore(),
        connectedPeerIds = connectedPeerIDs,
        myPeerId = myPeerID,
        nicknames = nicknames.map { (peerId, nickname) ->
            WalkiePeerNicknameFfi(peerId = peerId, nickname = nickname)
        },
        groups = groups.map { g ->
            WalkieGroupChannelFfi(conversationId = g.conversationID, name = g.name)
        }
    ).map { it.toAndroid() }

    /** The station nearest a tuner scroll offset, where station `i` sits at `i * spacingPx`. */
    fun nearestStation(offsetPx: Float, spacingPx: Float, count: Int): Int =
        walkieNearestStation(offsetPx, spacingPx, count)
}
