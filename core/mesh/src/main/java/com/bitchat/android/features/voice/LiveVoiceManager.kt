package com.bitchat.android.features.voice

import android.annotation.SuppressLint
import android.content.Context
import android.util.Log
import androidx.annotation.VisibleForTesting
import com.bitchat.android.mesh.GroupVoiceRoute
import com.bitchat.android.model.BitchatMessage
import com.bitchat.android.model.BitchatMessageType
import com.bitchat.android.model.mediaFileName
import com.bitchat.android.model.remoteMedia
import com.bitchat.android.services.AppStateStore
import com.bitchat.core.LiveVoiceActionFfi
import com.bitchat.core.LiveVoiceFinishedSummaryFfi
import com.bitchat.core.LiveVoiceKeyFfi
import com.bitchat.core.LiveVoiceNoteAbsorptionFfi
import com.bitchat.core.LiveVoiceReassembler
import com.bitchat.core.LiveVoiceScopeFfi
import com.bitchat.core.liveVoiceBurstIdFromFilename
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.io.File
import java.io.FileOutputStream
import java.util.Date
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference

enum class LiveVoiceScope { DIRECT_MESSAGE, PUBLIC_MESH, GROUP }

enum class LiveVoiceTransport { MESH, INTERNET }

/** Someone whose live burst is arriving right now. */
data class LiveTalker(
    val peerID: String,
    val nickname: String,
    val scope: LiveVoiceScope,
    /** The group's conversation ID in [LiveVoiceScope.GROUP]. */
    val groupConversationID: String? = null,
    val transport: LiveVoiceTransport = LiveVoiceTransport.MESH
)

sealed interface LiveVoiceEvent {
    val peerID: String
    val burstID: String
    val scope: LiveVoiceScope

    data class Started(
        override val peerID: String,
        override val burstID: String,
        override val scope: LiveVoiceScope
    ) : LiveVoiceEvent

    data class Finished(
        override val peerID: String,
        override val burstID: String,
        override val scope: LiveVoiceScope,
        val dataPackets: Int,
        val frames: Int,
        val bytes: Int,
        val expectedPackets: Int?,
        val missingPackets: Int,
        val path: String
    ) : LiveVoiceEvent

    data class Canceled(
        override val peerID: String,
        override val burstID: String,
        override val scope: LiveVoiceScope
    ) : LiveVoiceEvent

    data class Absorbed(
        override val peerID: String,
        override val burstID: String,
        override val scope: LiveVoiceScope,
        val finalizedPath: String
    ) : LiveVoiceEvent

    data class InternetPlayed(
        override val peerID: String,
        override val burstID: String,
        override val scope: LiveVoiceScope,
        val conversationID: String,
        val path: String,
        val durationMs: Long
    ) : LiveVoiceEvent
}

/**
 * Shared phone/Wear receiver: platform audio/file I/O and UI state shell backed by the
 * sans-I/O [LiveVoiceReassembler] state machine in `bitchat-core`.
 */
class LiveVoiceManager private constructor(private val context: Context) {
    companion object {
        private const val TAG = "LiveVoiceManager"
        private const val FINISHED_TTL_MS = 10 * 60 * 1_000L
        private const val FINISHED_FILE_CAP = 32
        private const val PLAYED_CAP = 64
        private const val SILENCED_CAP = 64
        private const val MAX_QUEUED_INTERNET_PLAYBACKS = 4
        private const val QUEUED_INTERNET_TTL_MS = 45_000L
        /** How long a fresh clip may take to download and still play aloud by itself. */
        private const val INTERNET_CLAIM_TTL_MS = 60_000L

        // The manager constructor immediately narrows this to context.applicationContext.
        @SuppressLint("StaticFieldLeak")
        @Volatile private var instance: LiveVoiceManager? = null

        fun getInstance(context: Context): LiveVoiceManager = instance ?: synchronized(this) {
            instance ?: LiveVoiceManager(context.applicationContext).also { instance = it }
        }

        fun burstIDFromVoiceFileName(fileName: String): String? =
            liveVoiceBurstIdFromFilename(fileName)

        /**
         * The name a recorded voice note is sent under. A live burst keeps its own, so the
         * receiver swaps it for the stream it already played and both ends derive the same
         * message ID; any other note gets a fresh unique name.
         */
        fun outgoingVoiceNoteName(localFileName: String): String =
            localFileName.takeIf { burstIDFromVoiceFileName(it) != null }
                ?: com.bitchat.android.model.OutgoingMediaFileName.voiceNote()
    }

    private class StreamHandle(
        val key: LiveVoiceKeyFfi,
        val nickname: String,
        var message: BitchatMessage,
        var file: File,
        val output: FileOutputStream,
        /** Null while the burst is not heard, and once it was silenced. */
        var player: LivePlaybackHandle?,
        /** The finalized group note, once it arrived before or during the live stream. */
        var note: BitchatMessage?,
        /** Optional callback invoked if this stream ends incomplete and restores [note]. */
        var onIncompleteRecovery: ((BitchatMessage) -> Unit)? = null,
        /** The finished internet copy of this burst, played if the stream ends incomplete. */
        var downloadedNote: File? = null
    )

    private data class FinishedFileEntry(
        val file: File,
        val isComplete: Boolean,
        val expiresAtMs: Long
    )

    private data class InternetPlayback(
        val key: LiveVoiceKeyFfi,
        val nickname: String,
        val file: File,
        val player: WalkiePlaybackHandle
    )

    private class QueuedInternetPlayback(
        val key: LiveVoiceKeyFfi,
        val nickname: String,
        val file: File,
        val expiresAtMs: Long
    )

    private val reassembler = LiveVoiceReassembler()
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val activeStreams = linkedMapOf<LiveVoiceKeyFfi, StreamHandle>()
    private val finishedFiles = linkedMapOf<LiveVoiceKeyFfi, FinishedFileEntry>()
    private val playedBursts = linkedMapOf<LiveVoiceKeyFfi, Long>()
    /** Bursts whose internet copy is being downloaded to play aloud, and when that stops being timely. */
    private val claimedInternetBursts = linkedMapOf<LiveVoiceKeyFfi, Long>()
    /** Bursts that were cut off when the headphones went. They only play again if asked to. */
    private val silencedBursts = linkedSetOf<LiveVoiceKeyFfi>()
    private val activeInternetPlaybacks = linkedMapOf<LiveVoiceKeyFfi, InternetPlayback>()
    private val queuedInternetPlaybacks = ArrayDeque<QueuedInternetPlayback>()
    private var deadlineJob: Job? = null
    private val _liveMessageIDs = MutableStateFlow<Set<String>>(emptySet())
    val liveMessageIDs: StateFlow<Set<String>> = _liveMessageIDs.asStateFlow()
    private val _activePublicTalker = MutableStateFlow<String?>(null)
    val activePublicTalker: StateFlow<String?> = _activePublicTalker.asStateFlow()
    private val _activeTalkers = MutableStateFlow<List<LiveTalker>>(emptyList())
    /** Every burst still being received, oldest first, in any scope. */
    val activeTalkers: StateFlow<List<LiveTalker>> = _activeTalkers.asStateFlow()
    private val _playbackLevel = MutableStateFlow(0f)
    /** Loudness (0..1) of the live burst playing aloud right now; 0 when nothing is playing. */
    val playbackLevel: StateFlow<Float> = _playbackLevel.asStateFlow()
    private val _events = MutableSharedFlow<LiveVoiceEvent>(extraBufferCapacity = 64)
    val events: SharedFlow<LiveVoiceEvent> = _events.asSharedFlow()

    @Volatile private var appForeground = false
    @Volatile private var visibleScope: LiveVoiceScope? = null
    @Volatile private var visiblePeerID: String? = null
    /** The live player that holds the speaker, until it has played out its buffered audio. */
    @Volatile private var activePlayer: LivePlaybackHandle? = null
    @Volatile private var activeFilePlayer: WalkiePlaybackHandle? = null
    @Volatile private var tunedScope: LiveVoiceScope? = null
    @Volatile private var tunedPeerID: String? = null

    @VisibleForTesting
    var filePlayerFactoryForTest:
        ((File, (Float) -> Unit, (Boolean, Long) -> Unit) -> WalkiePlaybackHandle)? = null

    @VisibleForTesting
    var livePlayerFactoryForTest: (((Float) -> Unit, () -> Unit) -> LivePlaybackHandle)? = null

    @VisibleForTesting
    var clockForTest: (() -> Long)? = null

    private fun nowMs(): Long = clockForTest?.invoke() ?: System.currentTimeMillis()

    init {
        liveDirectory().listFiles()
            ?.filter { it.name.startsWith("voice_live_") }
            ?.forEach { it.delete() }
        onHeadphonesRemoved(context, ::silenceCurrentVoices)
    }

    fun setAppForeground(foreground: Boolean) {
        appForeground = foreground
        if (!foreground) synchronized(this) { stopPlayingLocked() }
    }

    /**
     * The headphones are gone, so what was heard in private would now come out of the loudspeaker.
     * A live voice cannot be paused: what is playing or about to play falls silent for good, its
     * downloaded copy included. It is still received, and can be played from its row. Whoever
     * speaks next is heard as usual, since out loud is how a walkie-talkie plays without headphones.
     */
    @Synchronized
    private fun silenceCurrentVoices() {
        silencedBursts += activeStreams.keys + activeInternetPlaybacks.keys +
            claimedInternetBursts.keys + queuedInternetPlaybacks.map { it.key }
        while (silencedBursts.size > SILENCED_CAP) silencedBursts.remove(silencedBursts.first())
        stopPlayingLocked()
    }

    private fun stopPlayingLocked() {
        activePlayer?.stop()
        activePlayer = null
        activeStreams.values.forEach { handle ->
            handle.player?.stop()
            handle.player = null
        }
        stopInternetPlaybacksLocked()
        claimedInternetBursts.clear()
        queuedInternetPlaybacks.clear()
        _playbackLevel.value = 0f
        publishLiveState()
    }

    @Synchronized
    fun showPublicMesh() {
        visibleScope = LiveVoiceScope.PUBLIC_MESH
        visiblePeerID = null
        stopInaudibleInternetPlaybacksLocked()
    }

    @Synchronized
    fun showDirectMessage(peerID: String) {
        visibleScope = LiveVoiceScope.DIRECT_MESSAGE
        visiblePeerID = peerID
        stopInaudibleInternetPlaybacksLocked()
    }

    @Synchronized
    fun showGroup(conversationID: String) {
        visibleScope = LiveVoiceScope.GROUP
        visiblePeerID = conversationID
        stopInaudibleInternetPlaybacksLocked()
    }

    /**
     * While the phone's walkie-talkie is open it is tuned to one channel, and that channel, not
     * the conversation behind it, decides which new live bursts play aloud. [peerID] is the mesh
     * peer for a DM, the conversation ID for a group, and ignored for `#mesh`.
     */
    @Synchronized
    fun tuneWalkie(scope: LiveVoiceScope, peerID: String?) {
        tunedPeerID = peerID
        tunedScope = scope
        stopInaudibleInternetPlaybacksLocked()
    }

    /** The walkie-talkie closed: autoplay follows the visible conversation again. */
    @Synchronized
    fun clearWalkieTuning() {
        tunedScope = null
        tunedPeerID = null
        stopInaudibleInternetPlaybacksLocked()
    }

    @Synchronized
    fun clearVisibleConversation() {
        visibleScope = null
        visiblePeerID = null
        stopInaudibleInternetPlaybacksLocked()
    }

    private fun stopInaudibleInternetPlaybacksLocked() {
        stopInternetPlaybacksLocked { key -> !isAudible(key.scope.toAndroidScope(), key.privateConversationID()) }
        claimedInternetBursts.keys.removeAll { key -> !isAudible(key.scope.toAndroidScope(), key.privateConversationID()) }
        queuedInternetPlaybacks.removeAll { !isAudible(it.key.scope.toAndroidScope(), it.key.privateConversationID()) }
        publishLiveState()
    }

    @Synchronized
    fun isWalkieTunedToGroup(conversationID: String): Boolean =
        LiveVoicePreferences.isEnabled(context) &&
            appForeground &&
            tunedScope == LiveVoiceScope.GROUP &&
            tunedPeerID.equals(conversationID, ignoreCase = true)

    @Synchronized
    fun canAutoplayInternetGroupBurst(
        peerID: String,
        conversationID: String,
        burstID: String
    ): Boolean {
        if (!LiveVoicePreferences.isEnabled(context) || !appForeground) return false
        if (!isAudible(LiveVoiceScope.GROUP, conversationID)) return false
        pruneFinished()
        prunePlayed()
        val key = internetGroupKey(peerID, conversationID, burstID)
        if (key in activeStreams) return false
        if (finishedFiles[key]?.isComplete == true) return false
        if (key in playedBursts) return false
        if (key in silencedBursts) return false
        if ((claimedInternetBursts[key] ?: 0L) > nowMs()) return false
        if (key in activeInternetPlaybacks) return false
        if (queuedInternetPlaybacks.any { it.key == key }) return false
        return true
    }

    @Synchronized
    fun claimInternetGroupBurst(
        peerID: String,
        conversationID: String,
        burstID: String
    ): Boolean {
        if (!canAutoplayInternetGroupBurst(peerID, conversationID, burstID)) return false
        claimedInternetBursts[internetGroupKey(peerID, conversationID, burstID)] =
            nowMs() + INTERNET_CLAIM_TTL_MS
        return true
    }

    @Synchronized
    fun releaseInternetGroupBurst(
        peerID: String,
        conversationID: String,
        burstID: String
    ) {
        claimedInternetBursts.remove(internetGroupKey(peerID, conversationID, burstID))
    }

    /**
     * Plays the downloaded clip of a group burst, after whatever is on the speaker now. With
     * [requireClaim] it only plays while the claim taken before the download still holds: that is
     * dropped on leaving the conversation, and runs out if the download took too long to be live.
     *
     * Returns false if the clip won't play now. If the burst is still coming in over the mesh, the
     * clip is kept and plays only if that stream turns out to be incomplete.
     */
    @Synchronized
    fun playInternetGroupBurst(
        peerID: String,
        nickname: String,
        conversationID: String,
        burstID: String,
        file: File,
        requireClaim: Boolean = false
    ): Boolean {
        val key = internetGroupKey(peerID, conversationID, burstID)
        val claimedUntilMs = claimedInternetBursts.remove(key)
        if (requireClaim && (claimedUntilMs == null || claimedUntilMs <= nowMs())) return false
        pruneFinished()
        prunePlayed()
        activeStreams[key]?.let { handle ->
            if (file.isFile) handle.downloadedNote = file
            return false
        }
        if (
            !file.isFile ||
            finishedFiles[key]?.isComplete == true ||
            key in playedBursts ||
            key in activeInternetPlaybacks ||
            !canAutoplay(key)
        ) {
            return false
        }
        // Never cut off a voice that is already playing; delayed clips wait for their turn.
        if (hasActiveAudibleBleLocked() || activeInternetPlaybacks.isNotEmpty()) {
            enqueueInternetPlaybackLocked(key, nickname, file)
            return true
        }
        return startInternetGroupPlaybackLocked(key, nickname, file)
    }

    /** A live burst is playing aloud, or its last buffered words are. */
    private fun hasActiveAudibleBleLocked(): Boolean =
        activePlayer != null || activeStreams.values.any {
            it.player != null && isAudible(it.key.scope.toAndroidScope(), it.key.privateConversationID())
        }

    private fun enqueueInternetPlaybackLocked(key: LiveVoiceKeyFfi, nickname: String, file: File) {
        val now = nowMs()
        queuedInternetPlaybacks.removeAll { it.expiresAtMs <= now }
        if (queuedInternetPlaybacks.any { it.key == key }) return
        while (queuedInternetPlaybacks.size >= MAX_QUEUED_INTERNET_PLAYBACKS) {
            queuedInternetPlaybacks.removeFirst()
        }
        queuedInternetPlaybacks.addLast(
            QueuedInternetPlayback(
                key = key,
                nickname = nickname,
                file = file,
                expiresAtMs = now + QUEUED_INTERNET_TTL_MS
            )
        )
    }

    private fun drainQueuedInternetPlaybackLocked() {
        if (hasActiveAudibleBleLocked() || activeInternetPlaybacks.isNotEmpty()) return
        val now = nowMs()
        pruneFinished()
        prunePlayed()
        while (queuedInternetPlaybacks.isNotEmpty()) {
            val next = queuedInternetPlaybacks.removeFirst()
            if (next.expiresAtMs <= now) continue
            if (
                !next.file.isFile ||
                next.key in activeStreams ||
                finishedFiles[next.key]?.isComplete == true ||
                next.key in playedBursts ||
                next.key in activeInternetPlaybacks ||
                !canAutoplay(next.key)
            ) {
                continue
            }
            if (startInternetGroupPlaybackLocked(next.key, next.nickname, next.file)) {
                return
            }
        }
    }

    private fun startInternetGroupPlaybackLocked(
        key: LiveVoiceKeyFfi,
        nickname: String,
        file: File
    ): Boolean {
        val conversationID = key.groupConversationID() ?: return false
        val peerID = key.peerId
        val normalizedBurstID = key.burstId
        recordPlayed(key)
        stopInternetPlaybacksLocked()
        _playbackLevel.value = 0f

        val createdRef = AtomicReference<WalkiePlaybackHandle?>(null)
        var finishedBeforeInit = false
        var earlyFinish: Pair<Boolean, Long>? = null
        val onLevel: (Float) -> Unit = { level ->
            val current = createdRef.get()
            if (current != null && activeFilePlayer === current) {
                _playbackLevel.value = level
            }
        }
        val onFinished: (Boolean, Long) -> Unit = { completedNormally, durationMs ->
            synchronized(this@LiveVoiceManager) {
                val current = createdRef.get()
                if (current == null) {
                    finishedBeforeInit = true
                    earlyFinish = completedNormally to durationMs
                    return@synchronized
                }
                // Whoever stops a player takes it off the list first, so this one ended by itself.
                val endedByItself = activeInternetPlaybacks[key]?.player === current
                if (endedByItself) activeInternetPlaybacks.remove(key)
                if (activeFilePlayer === current) {
                    activeFilePlayer = null
                    _playbackLevel.value = 0f
                }
                publishLiveState()
                if (completedNormally) {
                    _events.tryEmit(
                        LiveVoiceEvent.InternetPlayed(
                            peerID = peerID,
                            burstID = normalizedBurstID,
                            scope = LiveVoiceScope.GROUP,
                            conversationID = conversationID,
                            path = file.absolutePath,
                            durationMs = durationMs
                        )
                    )
                }
                // An unplayable clip must not hold up the ones behind it.
                if (endedByItself) drainQueuedInternetPlaybackLocked()
            }
        }
        val player = filePlayerFactoryForTest?.invoke(file, onLevel, onFinished)
            ?: WalkieFilePlayer(file, onLevel, onFinished)
        createdRef.set(player)
        _events.tryEmit(LiveVoiceEvent.Started(peerID, normalizedBurstID, LiveVoiceScope.GROUP))
        if (finishedBeforeInit) {
            val (completedNormally, durationMs) = earlyFinish!!
            publishLiveState()
            if (completedNormally) {
                _events.tryEmit(
                    LiveVoiceEvent.InternetPlayed(
                        peerID = peerID,
                        burstID = normalizedBurstID,
                        scope = LiveVoiceScope.GROUP,
                        conversationID = conversationID,
                        path = file.absolutePath,
                        durationMs = durationMs
                    )
                )
            }
            drainQueuedInternetPlaybackLocked()
        } else {
            activeFilePlayer = player
            activeInternetPlaybacks[key] = InternetPlayback(key, nickname, file, player)
            publishLiveState()
        }
        return true
    }

    private class IngestResult(
        val accepted: Boolean,
        val recoveries: List<() -> Unit> = emptyList()
    )

    /**
     * Ingests a direct or `#mesh` frame. Returns false only when the frame itself violates the
     * live-voice wire/resource contract, which includes naming a group: those frames must be
     * authorized and go through [handleGroupFrame].
     */
    fun handleFrame(
        peerID: String,
        nickname: String,
        scope: LiveVoiceScope,
        payload: ByteArray,
        timestampMs: Long
    ): Boolean {
        val result = synchronized(this) {
            val packet = VoiceBurstPacket.decode(payload) ?: return false
            if (packet.groupID != null || scope == LiveVoiceScope.GROUP) return false
            if (!LiveVoicePreferences.isEnabled(context)) return true
            val scopeFfi = when (scope) {
                LiveVoiceScope.DIRECT_MESSAGE -> LiveVoiceScopeFfi.DirectMessage
                LiveVoiceScope.PUBLIC_MESH -> LiveVoiceScopeFfi.PublicMesh
                LiveVoiceScope.GROUP -> return false
            }
            val burstID = VoiceBurstPacket.burstIDHex(packet.burstID)
            val key = LiveVoiceKeyFfi(peerId = peerID, scope = scopeFfi, burstId = burstID)
            prunePlayed()
            if (key in playedBursts || key in activeInternetPlaybacks) return@synchronized IngestResult(true)
            if (key !in activeStreams &&
                scope == LiveVoiceScope.PUBLIC_MESH &&
                AppStateStore.refusesPublicStream(peerID, BitchatMessageType.Audio, burstID)
            ) {
                return@synchronized IngestResult(true)
            }
            ingestRawLocked(
                peerID = peerID,
                nickname = nickname,
                recipientNickname = AppStateStore.nickname.value,
                scopeFfi = scopeFfi,
                payload = payload,
                timestampMs = timestampMs,
                existingGroupNote = null
            )
        }
        result.recoveries.forEach { it() }
        return result.accepted
    }

    /** Ingests a frame spoken into a group by a member that [route] vouches for. */
    fun handleGroupFrame(
        peerID: String,
        route: GroupVoiceRoute,
        payload: ByteArray,
        timestampMs: Long
    ): Boolean {
        val result = synchronized(this) {
            val packet = VoiceBurstPacket.decode(payload) ?: return false
            if (packet.groupID == null) return false
            if (!LiveVoicePreferences.isEnabled(context)) return true
            val burstID = VoiceBurstPacket.burstIDHex(packet.burstID)
            val key = LiveVoiceKeyFfi(
                peerId = peerID,
                scope = LiveVoiceScopeFfi.Group(route.conversationID),
                burstId = burstID
            )
            prunePlayed()
            if (key in playedBursts || key in activeInternetPlaybacks) return@synchronized IngestResult(true)
            val existingNote = if (key !in activeStreams) {
                val note = groupNote(key)
                // The whole note was already fetched or recorded before this frame arrived.
                if (note != null && note.remoteMedia == null) return@synchronized IngestResult(true)
                note
            } else {
                null
            }
            ingestRawLocked(
                peerID = peerID,
                nickname = route.senderNickname,
                recipientNickname = route.groupName,
                scopeFfi = key.scope,
                payload = payload,
                timestampMs = timestampMs,
                existingGroupNote = existingNote
            )
        }
        result.recoveries.forEach { it() }
        return result.accepted
    }

    private fun ingestRawLocked(
        peerID: String,
        nickname: String,
        recipientNickname: String,
        scopeFfi: LiveVoiceScopeFfi,
        payload: ByteArray,
        timestampMs: Long,
        existingGroupNote: BitchatMessage?
    ): IngestResult {
        val nowMs = System.currentTimeMillis().coerceAtLeast(0L).toULong()
        val result = reassembler.ingestPacket(
            peerId = peerID,
            nickname = nickname,
            scope = scopeFfi,
            payload = payload,
            packetTimestampMs = timestampMs.coerceAtLeast(0L).toULong(),
            fallbackMessageId = UUID.randomUUID().toString().uppercase(),
            existingGroupNoteMessageId = existingGroupNote?.id,
            enforcePublicFreshness = false,
            nowMs = nowMs
        )
        val recoveries = applyActionsLocked(
            actions = result.actions,
            recipientNickname = recipientNickname,
            pendingGroupNote = existingGroupNote
        )
        rescheduleDeadlineLocked(result.nextDeadlineMs)
        return IngestResult(result.accepted, recoveries)
    }

    /** Swaps a finalized `voice_<burstID>.m4a` into its existing live row. */
    fun absorbFinalizedVoiceNote(message: BitchatMessage): Boolean {
        var recoveries: List<() -> Unit> = emptyList()
        val absorbed = synchronized(this) {
            if (message.type != BitchatMessageType.Audio) return false
            val peerID = message.senderPeerID ?: return false
            val fileName = File(message.content).name
            val messageScope = if (message.isPrivate) LiveVoiceScope.DIRECT_MESSAGE else LiveVoiceScope.PUBLIC_MESH
            val scopeFfi = if (message.isPrivate) LiveVoiceScopeFfi.DirectMessage else LiveVoiceScopeFfi.PublicMesh
            val nowMs = System.currentTimeMillis().coerceAtLeast(0L).toULong()

            val absorption = reassembler.absorbNote(peerID, scopeFfi, fileName, nowMs)
            if (absorption !is LiveVoiceNoteAbsorptionFfi.AbsorbedFinished) return false

            recoveries = applyActionsLocked(
                actions = absorption.extraActions,
                recipientNickname = AppStateStore.nickname.value,
                pendingGroupNote = null
            )
            rescheduleDeadlineLocked(reassembler.nextDeadlineMs())

            // Still open only if no audio arrived before the note: the note takes over its row.
            activeStreams.remove(absorption.key)?.let { handle ->
                runCatching { handle.output.close() }
                handle.player?.finishAfterDrain()
                handle.file.delete()
                publishLiveState()
            }
            val finishedEntry = finishedFiles.remove(absorption.key)
            // A private note that both ends know by the same ID takes that ID, as on iOS, so
            // reactions and receipts can find it. The live bubble it replaces goes.
            val sharedID = message.id.takeIf {
                messageScope == LiveVoiceScope.DIRECT_MESSAGE &&
                    com.bitchat.android.model.PrivateMediaMessageIdentity.isStableID(it)
            }
            val replacement = message.copy(
                id = sharedID ?: absorption.finishedMessageId,
                timestamp = Date(absorption.timestampMs.toLong()),
                sender = absorption.nickname,
                senderPeerID = peerID,
                isPrivate = messageScope == LiveVoiceScope.DIRECT_MESSAGE
            )
            if (messageScope == LiveVoiceScope.DIRECT_MESSAGE) {
                AppStateStore.replacePrivateMessage(
                    peerID = peerID,
                    oldID = absorption.finishedMessageId,
                    replacement = replacement,
                    forceRead = shouldMarkPrivateRead(messageScope, peerID)
                )
            } else {
                val isShown = AppStateStore.absorbPublicRecording(
                    absorption.finishedMessageId,
                    replacement.copy(id = message.id)
                )
                if (!isShown) File(message.content).delete()
            }
            finishedEntry?.file?.delete()
            _events.tryEmit(
                LiveVoiceEvent.Absorbed(peerID, absorption.key.burstId, messageScope, message.content)
            )
            true
        }
        recoveries.forEach { it() }
        return absorbed
    }

    /**
     * Gives the live row of a group burst the identity of its finalized note, which arrives as a
     * reference to a file on a server. The row keeps playing the recording made from the stream,
     * so nothing has to be downloaded to hear it again. If parts of the stream were lost, the row
     * becomes the note instead, which can be fetched whole. Returns false if there is no such row.
     */
    fun absorbFinalizedGroupNote(
        conversationID: String,
        message: BitchatMessage,
        onIncompleteRecovery: ((BitchatMessage) -> Unit)? = null
    ): Boolean {
        var recovery: (() -> Unit)? = null
        val absorbed = synchronized(this) {
            if (message.type != BitchatMessageType.Audio) return false
            val peerID = message.senderPeerID ?: return false
            val nowMs = System.currentTimeMillis().coerceAtLeast(0L).toULong()

            when (
                val absorption = reassembler.absorbNote(
                    peerId = peerID,
                    scope = LiveVoiceScopeFfi.Group(conversationID),
                    fileName = message.mediaFileName,
                    nowMs = nowMs
                )
            ) {
                LiveVoiceNoteAbsorptionFfi.NotMatched -> false

                is LiveVoiceNoteAbsorptionFfi.AttachedToActiveGroupStream -> {
                    val handle = activeStreams[absorption.key] ?: return false
                    if (handle.note != null) return false
                    reassembler.updateActiveMessageId(absorption.key, message.id)
                    handle.note = message
                    handle.onIncompleteRecovery = onIncompleteRecovery
                    val row = message.copy(
                        content = handle.file.absolutePath,
                        timestamp = handle.message.timestamp
                    )
                    replaceLiveRow(conversationID, absorption.liveMessageId, row)
                    handle.message = row
                    publishLiveState()
                    true
                }

                is LiveVoiceNoteAbsorptionFfi.AbsorbedFinished -> {
                    pruneFinished()
                    val finishedEntry = finishedFiles.remove(absorption.key)
                    val path = finishedEntry?.file?.absolutePath.orEmpty()
                    val row = message.copy(timestamp = Date(absorption.timestampMs.toLong()))
                    replaceLiveRow(
                        conversationID,
                        absorption.finishedMessageId,
                        if (absorption.isComplete && finishedEntry != null) row.copy(content = path) else row
                    )
                    if (!absorption.isComplete) finishedEntry?.file?.delete()
                    _events.tryEmit(
                        LiveVoiceEvent.Absorbed(peerID, absorption.key.burstId, LiveVoiceScope.GROUP, path)
                    )
                    if (!absorption.isComplete && onIncompleteRecovery != null) {
                        recovery = { onIncompleteRecovery(row) }
                    }
                    true
                }
            }
        }
        recovery?.invoke()
        return absorbed
    }

    /** We are no longer in this group: stop its voices and forget them. */
    @Synchronized
    fun discardGroup(conversationID: String) {
        queuedInternetPlaybacks.removeAll { it.key.groupConversationID().equals(conversationID, ignoreCase = true) }
        val actions = reassembler.discardGroup(conversationID)
        applyActionsLocked(actions, recipientNickname = "", pendingGroupNote = null)
        finishedFiles.keys.removeAll { it.groupConversationID().equals(conversationID, ignoreCase = true) }
        playedBursts.keys.removeAll { it.groupConversationID().equals(conversationID, ignoreCase = true) }
        silencedBursts.removeAll { it.groupConversationID().equals(conversationID, ignoreCase = true) }
        claimedInternetBursts.keys.removeAll { it.groupConversationID().equals(conversationID, ignoreCase = true) }
        stopInternetPlaybacksLocked { it.groupConversationID().equals(conversationID, ignoreCase = true) }
        rescheduleDeadlineLocked(reassembler.nextDeadlineMs())
        publishLiveState()
    }

    @Synchronized
    fun reset() {
        queuedInternetPlaybacks.clear()
        val actions = reassembler.reset()
        applyActionsLocked(actions, recipientNickname = "", pendingGroupNote = null)
        deadlineJob?.cancel()
        deadlineJob = null
        activePlayer?.stop()
        activePlayer = null
        stopInternetPlaybacksLocked()
        activeFilePlayer?.stop()
        activeFilePlayer = null
        _playbackLevel.value = 0f
        finishedFiles.clear()
        playedBursts.clear()
        silencedBursts.clear()
        claimedInternetBursts.clear()
        publishLiveState()
    }

    private fun applyActionsLocked(
        actions: List<LiveVoiceActionFfi>,
        recipientNickname: String,
        pendingGroupNote: BitchatMessage?
    ): List<() -> Unit> {
        if (actions.isEmpty()) return emptyList()
        val recoveries = mutableListOf<() -> Unit>()
        for (action in actions) {
            when (action) {
                is LiveVoiceActionFfi.Started -> handleStartedLocked(
                    action = action,
                    recipientNickname = recipientNickname,
                    note = if (action.hadExistingGroupNote) pendingGroupNote else null
                )
                is LiveVoiceActionFfi.DeliverFrames -> handleDeliverFramesLocked(action)
                is LiveVoiceActionFfi.Finished -> handleFinishedLocked(action.summary, recoveries)
                is LiveVoiceActionFfi.RemovedEmpty -> handleRemovedEmptyLocked(action, recoveries)
                is LiveVoiceActionFfi.Canceled -> handleCanceledLocked(action)
            }
        }
        publishLiveState()
        return recoveries
    }

    private fun handleStartedLocked(
        action: LiveVoiceActionFfi.Started,
        recipientNickname: String,
        note: BitchatMessage?
    ) {
        val key = action.key
        val file = File(
            liveDirectory(),
            "voice_live_${key.burstId}_${key.peerId}_${key.fileSuffix()}.aac"
        )
        file.parentFile?.mkdirs()
        file.delete()
        val output = runCatching { FileOutputStream(file) }.getOrNull()
        if (output == null) {
            Log.e(TAG, "Failed to create live voice recording file")
            return
        }
        val conversationID = key.privateConversationID()
        val message = note?.copy(content = file.absolutePath) ?: BitchatMessage(
            id = action.messageId,
            sender = action.nickname,
            content = file.absolutePath,
            type = BitchatMessageType.Audio,
            timestamp = Date(action.timestampMs.toLong()),
            isPrivate = conversationID != null,
            recipientNickname = recipientNickname.takeIf { conversationID != null },
            senderPeerID = key.peerId
        )
        if (conversationID != null) {
            val isRead = shouldMarkPrivateRead(key.scope.toAndroidScope(), conversationID)
            if (note != null) AppStateStore.upsertPrivateMessage(conversationID, message, isRead)
            else AppStateStore.addPrivateMessage(conversationID, message, isRead)
        } else {
            AppStateStore.addPublicMessage(message, isLive = true)
        }
        val player = if (canAutoplay(key)) {
            stopInternetPlaybacksLocked()
            activePlayer?.stop()
            lateinit var created: LivePlaybackHandle
            // Only the newest player may drive the level; a superseded one finishing late
            // must not zero the meter under the voice now playing.
            val onLevel: (Float) -> Unit = { level ->
                if (activePlayer === created) _playbackLevel.value = level
            }
            val onFinished: () -> Unit = {
                synchronized(this@LiveVoiceManager) {
                    if (activePlayer === created) {
                        activePlayer = null
                        drainQueuedInternetPlaybackLocked()
                    }
                }
            }
            created = livePlayerFactoryForTest?.invoke(onLevel, onFinished)
                ?: PttAudioPlayer(onLevel, onFinished)
            created.also { activePlayer = it }
        } else null
        activeStreams[key] = StreamHandle(key, action.nickname, message, file, output, player, note)
        _events.tryEmit(LiveVoiceEvent.Started(key.peerId, key.burstId, key.scope.toAndroidScope()))
    }

    private fun handleDeliverFramesLocked(action: LiveVoiceActionFfi.DeliverFrames) {
        val handle = activeStreams[action.key] ?: return
        action.frames.forEach { frame ->
            runCatching { handle.output.write(AdtsFramer.frame(frame)) }
        }
        runCatching { handle.output.flush() }
        handle.player?.enqueue(action.frames)
    }

    private fun handleFinishedLocked(
        summary: LiveVoiceFinishedSummaryFfi,
        recoveries: MutableList<() -> Unit>
    ) {
        val handle = activeStreams.remove(summary.key) ?: return
        runCatching { handle.output.close() }
        handle.player?.finishAfterDrain()

        val note = handle.note
        val fallback = File(
            handle.file.parentFile,
            finalizedFileName(summary.key)
        )
        fallback.delete()
        if (summary.isComplete) recordPlayed(summary.key)
        val keepsRecording = note == null || (summary.isComplete && showsRecording(handle))
        val restoredNote = if (note != null && !keepsRecording) showNote(handle, note) else null
        if (handle.file.renameTo(fallback)) handle.file = fallback

        val finalizedMessage = handle.message.copy(content = handle.file.absolutePath)
        val conversationID = summary.key.privateConversationID()
        val androidScope = summary.key.scope.toAndroidScope()
        if (conversationID != null) {
            if (keepsRecording) {
                AppStateStore.upsertPrivateMessage(
                    conversationID,
                    finalizedMessage,
                    shouldMarkPrivateRead(androidScope, conversationID)
                )
            }
        } else {
            val isShown = AppStateStore.upsertPublicMessage(finalizedMessage)
            if (!isShown) handle.file.delete()
        }

        pruneFinished()
        if (note == null) {
            finishedFiles[summary.key] = FinishedFileEntry(
                file = handle.file,
                isComplete = summary.isComplete,
                expiresAtMs = System.currentTimeMillis() + FINISHED_TTL_MS
            )
            while (finishedFiles.size > FINISHED_FILE_CAP) {
                val oldest = finishedFiles.minByOrNull { it.value.expiresAtMs }?.key ?: break
                finishedFiles.remove(oldest)
            }
        }

        _events.tryEmit(
            LiveVoiceEvent.Finished(
                peerID = summary.key.peerId,
                burstID = summary.key.burstId,
                scope = androidScope,
                dataPackets = summary.dataPackets.toInt(),
                frames = summary.frames.toInt(),
                bytes = summary.bytes.toInt(),
                expectedPackets = summary.expectedPackets?.toInt(),
                missingPackets = summary.missingPackets.toInt(),
                path = handle.file.absolutePath
            )
        )
        if (note != null) {
            _events.tryEmit(
                LiveVoiceEvent.Absorbed(
                    summary.key.peerId,
                    summary.key.burstId,
                    androidScope,
                    handle.file.absolutePath
                )
            )
            if (!keepsRecording) handle.file.delete()
        }
        if (!summary.isComplete) queueDownloadedNoteLocked(handle)
        drainQueuedInternetPlaybackLocked()
        val callback = handle.onIncompleteRecovery
        if (restoredNote != null && callback != null) {
            recoveries += { callback(restoredNote) }
        }
    }

    private fun handleRemovedEmptyLocked(
        action: LiveVoiceActionFfi.RemovedEmpty,
        recoveries: MutableList<() -> Unit>
    ) {
        val handle = activeStreams.remove(action.key) ?: return
        runCatching { handle.output.close() }
        handle.player?.finishAfterDrain()
        val note = handle.note
        val restoredNote = if (note != null) showNote(handle, note) else null
        if (note == null) removeBubble(handle)
        handle.file.delete()
        queueDownloadedNoteLocked(handle)
        drainQueuedInternetPlaybackLocked()
        val callback = handle.onIncompleteRecovery
        if (restoredNote != null && callback != null) {
            recoveries += { callback(restoredNote) }
        }
    }

    private fun handleCanceledLocked(action: LiveVoiceActionFfi.Canceled) {
        val handle = activeStreams.remove(action.key) ?: return
        handle.player?.stop()
        runCatching { handle.output.close() }
        removeBubble(handle)
        handle.file.delete()
        _events.tryEmit(
            LiveVoiceEvent.Canceled(
                action.key.peerId,
                action.key.burstId,
                action.key.scope.toAndroidScope()
            )
        )
        drainQueuedInternetPlaybackLocked()
    }

    /** The stream lost parts of the burst, but its whole recording is already here. */
    private fun queueDownloadedNoteLocked(handle: StreamHandle) {
        val file = handle.downloadedNote ?: return
        enqueueInternetPlaybackLocked(handle.key, handle.nickname, file)
    }

    private fun rescheduleDeadlineLocked(nextDeadlineMs: ULong?) {
        deadlineJob?.cancel()
        deadlineJob = null
        val target = nextDeadlineMs?.toLong() ?: return
        val delayMs = (target - System.currentTimeMillis()).coerceAtLeast(1L)
        deadlineJob = scope.launch {
            delay(delayMs)
            val recoveries = synchronized(this@LiveVoiceManager) {
                val tick = reassembler.tick(System.currentTimeMillis().coerceAtLeast(0L).toULong())
                val pending = applyActionsLocked(tick.actions, recipientNickname = "", pendingGroupNote = null)
                rescheduleDeadlineLocked(tick.nextDeadlineMs)
                pending
            }
            recoveries.forEach { it() }
        }
    }

    private fun replaceLiveRow(conversationID: String, liveID: String, row: BitchatMessage) =
        AppStateStore.replacePrivateMessage(
            peerID = conversationID,
            oldID = liveID,
            replacement = row,
            forceRead = shouldMarkPrivateRead(LiveVoiceScope.GROUP, conversationID)
        )

    private fun groupNoteBurstID(message: BitchatMessage): String? {
        if (message.type != BitchatMessageType.Audio) return null
        return burstIDFromVoiceFileName(message.mediaFileName)
    }

    /** The finalized note of this group burst, if it got here before any of the stream did. */
    private fun groupNote(key: LiveVoiceKeyFfi): BitchatMessage? {
        val conversationID = (key.scope as? LiveVoiceScopeFfi.Group)?.conversationId ?: return null
        val recordedName = finalizedFileName(key)
        return groupRows(conversationID).lastOrNull {
            it.wireMessageID != null && it.senderPeerID == key.peerId &&
                (groupNoteBurstID(it) == key.burstId || File(it.content).name == recordedName)
        }
    }

    private fun finalizedFileName(key: LiveVoiceKeyFfi): String =
        "voice_${key.burstId}_${key.peerId}_${key.fileSuffix()}.aac"

    private fun groupRows(conversationID: String): List<BitchatMessage> =
        AppStateStore.privateMessages.value[conversationID].orEmpty()

    /** Turns the row back into the note that can be fetched whole, unless that already happened. */
    private fun showNote(handle: StreamHandle, note: BitchatMessage): BitchatMessage? {
        if (!showsRecording(handle)) return null
        val conversationID = requireNotNull(handle.key.groupConversationID())
        val restored = note.copy(timestamp = handle.message.timestamp)
        AppStateStore.upsertPrivateMessage(
            conversationID,
            restored,
            shouldMarkPrivateRead(LiveVoiceScope.GROUP, conversationID)
        )
        return restored
    }

    /** Whether the row still plays the recording this stream is writing. */
    private fun showsRecording(handle: StreamHandle): Boolean {
        val conversationID = requireNotNull(handle.key.groupConversationID())
        return groupRows(conversationID)
            .any { it.id == handle.message.id && it.content == handle.message.content }
    }

    private fun removeBubble(handle: StreamHandle) {
        if (handle.key.privateConversationID() != null) {
            AppStateStore.removePrivateMessage(handle.message.id)
        } else {
            AppStateStore.removePublicMessage(handle.message.id)
        }
    }

    private fun publishLiveState() {
        val talkers = reassembler.activeTalkers()
        _liveMessageIDs.value = talkers.mapTo(linkedSetOf()) { it.messageId }
        val meshTalkers = talkers.map {
            LiveTalker(
                peerID = it.key.peerId,
                nickname = it.nickname,
                scope = it.key.scope.toAndroidScope(),
                groupConversationID = it.key.groupConversationID(),
                transport = LiveVoiceTransport.MESH
            )
        }
        val internetTalkers = activeInternetPlaybacks.values.map {
            LiveTalker(
                peerID = it.key.peerId,
                nickname = it.nickname,
                scope = it.key.scope.toAndroidScope(),
                groupConversationID = it.key.groupConversationID(),
                transport = LiveVoiceTransport.INTERNET
            )
        }
        _activeTalkers.value = meshTalkers + internetTalkers
        _activePublicTalker.value = talkers
            .firstOrNull { it.key.scope is LiveVoiceScopeFfi.PublicMesh }
            ?.nickname
    }

    private fun internetGroupKey(
        peerID: String,
        conversationID: String,
        burstID: String
    ): LiveVoiceKeyFfi = LiveVoiceKeyFfi(
        peerId = peerID,
        scope = LiveVoiceScopeFfi.Group(conversationID),
        burstId = burstID.lowercase()
    )

    private fun stopInternetPlaybacksLocked(predicate: (LiveVoiceKeyFfi) -> Boolean = { true }) {
        val toStop = activeInternetPlaybacks.entries.filter { predicate(it.key) }
        if (toStop.isEmpty()) return
        toStop.forEach { (key, playback) ->
            activeInternetPlaybacks.remove(key)
            if (activeFilePlayer === playback.player) {
                activeFilePlayer = null
                _playbackLevel.value = 0f
            }
            playback.player.stop()
        }
    }

    private fun prunePlayed() {
        val now = System.currentTimeMillis()
        playedBursts.entries.removeAll { it.value <= now }
        while (playedBursts.size > PLAYED_CAP) {
            val oldest = playedBursts.minByOrNull { it.value }?.key ?: break
            playedBursts.remove(oldest)
        }
    }

    private fun recordPlayed(key: LiveVoiceKeyFfi) {
        prunePlayed()
        while (playedBursts.size >= PLAYED_CAP) {
            val oldest = playedBursts.minByOrNull { it.value }?.key ?: break
            playedBursts.remove(oldest)
        }
        playedBursts[key] = System.currentTimeMillis() + FINISHED_TTL_MS
    }

    private fun pruneFinished() {
        val now = System.currentTimeMillis()
        finishedFiles.entries.removeAll { it.value.expiresAtMs <= now }
        while (finishedFiles.size > FINISHED_FILE_CAP) {
            val oldest = finishedFiles.minByOrNull { it.value.expiresAtMs }?.key ?: break
            finishedFiles.remove(oldest)
        }
    }

    private fun canAutoplay(key: LiveVoiceKeyFfi): Boolean =
        LiveVoicePreferences.isEnabled(context) && appForeground && key !in silencedBursts &&
            isAudible(key.scope.toAndroidScope(), key.privateConversationID())

    private fun isAudible(scope: LiveVoiceScope, conversationID: String?): Boolean {
        val tuned = tunedScope ?: return isVisible(scope, conversationID)
        return tuned == scope && (scope == LiveVoiceScope.PUBLIC_MESH ||
            tunedPeerID.equals(conversationID, ignoreCase = true))
    }

    private fun isVisible(scope: LiveVoiceScope, conversationID: String?): Boolean =
        appForeground &&
            visibleScope == scope &&
            (scope == LiveVoiceScope.PUBLIC_MESH || visiblePeerID == conversationID)

    /**
     * Separate from [isVisible]/[isAudible]: audio may keep playing on Info/Shared Media pages,
     * while private messages are only marked read when the thread or tuned walkie is active.
     */
    private fun shouldMarkPrivateRead(scope: LiveVoiceScope, conversationID: String): Boolean =
        AppStateStore.isViewingPrivateConversation(conversationID) ||
            (appForeground && tunedScope == scope && tunedPeerID.equals(conversationID, ignoreCase = true))

    private fun liveDirectory(): File = File(context.cacheDir, "files/incoming").apply { mkdirs() }

    private fun LiveVoiceScopeFfi.toAndroidScope(): LiveVoiceScope = when (this) {
        LiveVoiceScopeFfi.DirectMessage -> LiveVoiceScope.DIRECT_MESSAGE
        LiveVoiceScopeFfi.PublicMesh -> LiveVoiceScope.PUBLIC_MESH
        is LiveVoiceScopeFfi.Group -> LiveVoiceScope.GROUP
    }

    private fun LiveVoiceKeyFfi.groupConversationID(): String? =
        (scope as? LiveVoiceScopeFfi.Group)?.conversationId

    private fun LiveVoiceKeyFfi.privateConversationID(): String? = when (val s = scope) {
        LiveVoiceScopeFfi.PublicMesh -> null
        LiveVoiceScopeFfi.DirectMessage -> peerId
        is LiveVoiceScopeFfi.Group -> s.conversationId
    }

    private fun LiveVoiceKeyFfi.fileSuffix(): String = when (val s = scope) {
        LiveVoiceScopeFfi.PublicMesh -> "mesh"
        LiveVoiceScopeFfi.DirectMessage -> "dm"
        is LiveVoiceScopeFfi.Group -> s.conversationId
    }
}
