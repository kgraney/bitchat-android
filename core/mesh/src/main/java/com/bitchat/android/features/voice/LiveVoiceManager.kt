package com.bitchat.android.features.voice

import android.annotation.SuppressLint
import android.content.Context
import android.util.Log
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

enum class LiveVoiceScope { DIRECT_MESSAGE, PUBLIC_MESH, GROUP }

/** Someone whose live burst is arriving right now. */
data class LiveTalker(
    val peerID: String,
    val nickname: String,
    val scope: LiveVoiceScope,
    /** The group's conversation ID in [LiveVoiceScope.GROUP]. */
    val groupConversationID: String? = null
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
}

/**
 * Shared phone/Wear receiver: platform audio/file I/O and UI state shell backed by the
 * sans-I/O [LiveVoiceReassembler] state machine in `bitchat-core`.
 */
class LiveVoiceManager private constructor(private val context: Context) {
    companion object {
        private const val TAG = "LiveVoiceManager"
        private const val FINISHED_FILE_CAP = 32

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
        val player: PttAudioPlayer?,
        /** The finalized group note, once it arrived before or during the live stream. */
        var note: BitchatMessage?
    )

    private val reassembler = LiveVoiceReassembler()
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val activeStreams = linkedMapOf<LiveVoiceKeyFfi, StreamHandle>()
    private val finishedFiles = linkedMapOf<LiveVoiceKeyFfi, File>()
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
    @Volatile private var activePlayer: PttAudioPlayer? = null
    @Volatile private var tunedScope: LiveVoiceScope? = null
    @Volatile private var tunedPeerID: String? = null

    init {
        liveDirectory().listFiles()
            ?.filter { it.name.startsWith("voice_live_") }
            ?.forEach { it.delete() }
    }

    fun setAppForeground(foreground: Boolean) {
        appForeground = foreground
        if (!foreground) {
            synchronized(this) {
                activePlayer?.stop()
                activePlayer = null
                activeStreams.values.forEach { handle -> handle.player?.stop() }
                _playbackLevel.value = 0f
            }
        }
    }

    fun showPublicMesh() {
        visibleScope = LiveVoiceScope.PUBLIC_MESH
        visiblePeerID = null
    }

    fun showDirectMessage(peerID: String) {
        visibleScope = LiveVoiceScope.DIRECT_MESSAGE
        visiblePeerID = peerID
    }

    fun showGroup(conversationID: String) {
        visibleScope = LiveVoiceScope.GROUP
        visiblePeerID = conversationID
    }

    /**
     * While the phone's walkie-talkie is open it is tuned to one channel, and that channel, not
     * the conversation behind it, decides which new live bursts play aloud. [peerID] is the mesh
     * peer for a DM, the conversation ID for a group, and ignored for `#mesh`.
     */
    fun tuneWalkie(scope: LiveVoiceScope, peerID: String?) {
        tunedPeerID = peerID
        tunedScope = scope
    }

    /** The walkie-talkie closed: autoplay follows the visible conversation again. */
    fun clearWalkieTuning() {
        tunedScope = null
        tunedPeerID = null
    }

    fun clearVisibleConversation() {
        visibleScope = null
        visiblePeerID = null
    }

    /**
     * Ingests a direct or `#mesh` frame. Returns false only when the frame itself violates the
     * live-voice wire/resource contract, which includes naming a group: those frames must be
     * authorized and go through [handleGroupFrame].
     */
    @Synchronized
    fun handleFrame(
        peerID: String,
        nickname: String,
        scope: LiveVoiceScope,
        payload: ByteArray,
        timestampMs: Long
    ): Boolean {
        if (scope == LiveVoiceScope.GROUP) return false
        if (!LiveVoicePreferences.isEnabled(context)) return true
        val scopeFfi = when (scope) {
            LiveVoiceScope.DIRECT_MESSAGE -> LiveVoiceScopeFfi.DirectMessage
            LiveVoiceScope.PUBLIC_MESH -> LiveVoiceScopeFfi.PublicMesh
            LiveVoiceScope.GROUP -> return false
        }
        return ingestRaw(
            peerID = peerID,
            nickname = nickname,
            recipientNickname = AppStateStore.nickname.value,
            scopeFfi = scopeFfi,
            payload = payload,
            timestampMs = timestampMs,
            existingGroupNote = null
        )
    }

    /** Ingests a frame spoken into a group by a member that [route] vouches for. */
    @Synchronized
    fun handleGroupFrame(
        peerID: String,
        route: GroupVoiceRoute,
        payload: ByteArray,
        timestampMs: Long
    ): Boolean {
        if (!LiveVoicePreferences.isEnabled(context)) return true
        val packet = VoiceBurstPacket.decode(payload) ?: return false
        if (packet.groupID == null) return false
        val burstID = VoiceBurstPacket.burstIDHex(packet.burstID)
        val key = LiveVoiceKeyFfi(
            peerId = peerID,
            scope = LiveVoiceScopeFfi.Group(route.conversationID),
            burstId = burstID
        )
        val existingNote = if (key !in activeStreams) {
            val note = groupNote(key)
            // The whole note was already fetched or recorded before this frame arrived.
            if (note != null && note.remoteMedia == null) return true
            note
        } else {
            null
        }
        return ingestRaw(
            peerID = peerID,
            nickname = route.senderNickname,
            recipientNickname = route.groupName,
            scopeFfi = key.scope,
            payload = payload,
            timestampMs = timestampMs,
            existingGroupNote = existingNote
        )
    }

    private fun ingestRaw(
        peerID: String,
        nickname: String,
        recipientNickname: String,
        scopeFfi: LiveVoiceScopeFfi,
        payload: ByteArray,
        timestampMs: Long,
        existingGroupNote: BitchatMessage?
    ): Boolean {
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
        applyActions(
            actions = result.actions,
            recipientNickname = recipientNickname,
            pendingGroupNote = existingGroupNote
        )
        rescheduleDeadline(result.nextDeadlineMs)
        return result.accepted
    }

    /** Swaps a finalized `voice_<burstID>.m4a` into its existing live row. */
    @Synchronized
    fun absorbFinalizedVoiceNote(message: BitchatMessage): Boolean {
        if (message.type != BitchatMessageType.Audio) return false
        val peerID = message.senderPeerID ?: return false
        val fileName = File(message.content).name
        val messageScope = if (message.isPrivate) LiveVoiceScope.DIRECT_MESSAGE else LiveVoiceScope.PUBLIC_MESH
        val scopeFfi = if (message.isPrivate) LiveVoiceScopeFfi.DirectMessage else LiveVoiceScopeFfi.PublicMesh
        val nowMs = System.currentTimeMillis().coerceAtLeast(0L).toULong()

        val absorption = reassembler.absorbNote(peerID, scopeFfi, fileName, nowMs)
        if (absorption !is LiveVoiceNoteAbsorptionFfi.AbsorbedFinished) return false

        applyActions(absorption.extraActions, recipientNickname = AppStateStore.nickname.value, pendingGroupNote = null)
        rescheduleDeadline(reassembler.nextDeadlineMs())

        // Still open only if no audio arrived before the note: the note takes over its row.
        activeStreams.remove(absorption.key)?.let { handle ->
            runCatching { handle.output.close() }
            handle.player?.finishAfterDrain()
            handle.file.delete()
            publishLiveState()
        }
        val finishedFile = finishedFiles.remove(absorption.key)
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
                forceRead = isVisible(messageScope, peerID)
            )
        } else {
            AppStateStore.upsertPublicMessage(replacement)
        }
        finishedFile?.delete()
        _events.tryEmit(LiveVoiceEvent.Absorbed(peerID, absorption.key.burstId, messageScope, message.content))
        return true
    }

    /**
     * Gives the live row of a group burst the identity of its finalized note, which arrives as a
     * reference to a file on a server. The row keeps playing the recording made from the stream,
     * so nothing has to be downloaded to hear it again. If parts of the stream were lost, the row
     * becomes the note instead, which can be fetched whole. Returns false if there is no such row.
     */
    @Synchronized
    fun absorbFinalizedGroupNote(conversationID: String, message: BitchatMessage): Boolean {
        if (message.type != BitchatMessageType.Audio) return false
        val peerID = message.senderPeerID ?: return false
        val nowMs = System.currentTimeMillis().coerceAtLeast(0L).toULong()

        return when (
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
                reassembler.updateActiveMessageId(absorption.key, message.id)
                handle.note = message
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
                val finishedFile = finishedFiles.remove(absorption.key)
                val path = finishedFile?.absolutePath.orEmpty()
                val row = message.copy(timestamp = Date(absorption.timestampMs.toLong()))
                replaceLiveRow(
                    conversationID,
                    absorption.finishedMessageId,
                    if (absorption.isComplete && finishedFile != null) row.copy(content = path) else row
                )
                if (!absorption.isComplete) finishedFile?.delete()
                _events.tryEmit(
                    LiveVoiceEvent.Absorbed(peerID, absorption.key.burstId, LiveVoiceScope.GROUP, path)
                )
                true
            }
        }
    }

    /** We are no longer in this group: stop its voices and forget them. */
    @Synchronized
    fun discardGroup(conversationID: String) {
        val actions = reassembler.discardGroup(conversationID)
        applyActions(actions, recipientNickname = "", pendingGroupNote = null)
        finishedFiles.keys.removeAll { (it.scope as? LiveVoiceScopeFfi.Group)?.conversationId == conversationID }
        rescheduleDeadline(reassembler.nextDeadlineMs())
    }

    @Synchronized
    fun reset() {
        val actions = reassembler.reset()
        applyActions(actions, recipientNickname = "", pendingGroupNote = null)
        deadlineJob?.cancel()
        deadlineJob = null
        activePlayer?.stop()
        activePlayer = null
        _playbackLevel.value = 0f
        finishedFiles.clear()
        publishLiveState()
    }

    private fun applyActions(
        actions: List<LiveVoiceActionFfi>,
        recipientNickname: String,
        pendingGroupNote: BitchatMessage?
    ) {
        if (actions.isEmpty()) return
        for (action in actions) {
            when (action) {
                is LiveVoiceActionFfi.Started -> handleStarted(
                    action = action,
                    recipientNickname = recipientNickname,
                    note = if (action.hadExistingGroupNote) pendingGroupNote else null
                )
                is LiveVoiceActionFfi.DeliverFrames -> handleDeliverFrames(action)
                is LiveVoiceActionFfi.Finished -> handleFinished(action.summary)
                is LiveVoiceActionFfi.RemovedEmpty -> handleRemovedEmpty(action)
                is LiveVoiceActionFfi.Canceled -> handleCanceled(action)
            }
        }
        publishLiveState()
    }

    private fun handleStarted(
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
            val isRead = isVisible(key.scope.toAndroidScope(), conversationID)
            if (note != null) AppStateStore.upsertPrivateMessage(conversationID, message, isRead)
            else AppStateStore.addPrivateMessage(conversationID, message, isRead)
        } else {
            AppStateStore.addPublicMessage(message)
        }
        val player = if (canAutoplay(key)) {
            activePlayer?.stop()
            lateinit var created: PttAudioPlayer
            // Only the newest player may drive the level; a superseded one finishing late
            // must not zero the meter under the voice now playing.
            created = PttAudioPlayer { level -> if (activePlayer === created) _playbackLevel.value = level }
            created.also { activePlayer = it }
        } else null
        activeStreams[key] = StreamHandle(key, action.nickname, message, file, output, player, note)
        _events.tryEmit(LiveVoiceEvent.Started(key.peerId, key.burstId, key.scope.toAndroidScope()))
    }

    private fun handleDeliverFrames(action: LiveVoiceActionFfi.DeliverFrames) {
        val handle = activeStreams[action.key] ?: return
        action.frames.forEach { frame ->
            runCatching { handle.output.write(AdtsFramer.frame(frame)) }
        }
        runCatching { handle.output.flush() }
        handle.player?.enqueue(action.frames)
    }

    private fun handleFinished(summary: LiveVoiceFinishedSummaryFfi) {
        val handle = activeStreams.remove(summary.key) ?: return
        runCatching { handle.output.close() }
        handle.player?.finishAfterDrain()

        val note = handle.note
        val fallback = File(
            handle.file.parentFile,
            finalizedFileName(summary.key)
        )
        fallback.delete()
        val keepsRecording = note == null || (summary.isComplete && showsRecording(handle))
        if (note != null && !keepsRecording) showNote(handle, note)
        if (handle.file.renameTo(fallback)) handle.file = fallback

        val finalizedMessage = handle.message.copy(content = handle.file.absolutePath)
        val conversationID = summary.key.privateConversationID()
        if (conversationID != null) {
            if (keepsRecording) {
                AppStateStore.upsertPrivateMessage(
                    conversationID,
                    finalizedMessage,
                    isVisible(summary.key.scope.toAndroidScope(), conversationID)
                )
            }
        } else {
            AppStateStore.upsertPublicMessage(finalizedMessage)
        }

        if (note == null) {
            finishedFiles[summary.key] = handle.file
            while (finishedFiles.size > FINISHED_FILE_CAP) {
                val oldest = finishedFiles.keys.firstOrNull() ?: break
                finishedFiles.remove(oldest)
            }
        }

        val androidScope = summary.key.scope.toAndroidScope()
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
    }

    private fun handleRemovedEmpty(action: LiveVoiceActionFfi.RemovedEmpty) {
        val handle = activeStreams.remove(action.key) ?: return
        runCatching { handle.output.close() }
        handle.player?.finishAfterDrain()
        val note = handle.note
        if (note != null) showNote(handle, note) else removeBubble(handle)
        handle.file.delete()
    }

    private fun handleCanceled(action: LiveVoiceActionFfi.Canceled) {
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
    }

    private fun rescheduleDeadline(nextDeadlineMs: ULong?) {
        deadlineJob?.cancel()
        deadlineJob = null
        val target = nextDeadlineMs?.toLong() ?: return
        val delayMs = (target - System.currentTimeMillis()).coerceAtLeast(1L)
        deadlineJob = scope.launch {
            delay(delayMs)
            synchronized(this@LiveVoiceManager) {
                val tick = reassembler.tick(System.currentTimeMillis().coerceAtLeast(0L).toULong())
                applyActions(tick.actions, recipientNickname = "", pendingGroupNote = null)
                rescheduleDeadline(tick.nextDeadlineMs)
            }
        }
    }

    private fun replaceLiveRow(conversationID: String, liveID: String, row: BitchatMessage) =
        AppStateStore.replacePrivateMessage(
            peerID = conversationID,
            oldID = liveID,
            replacement = row,
            forceRead = isVisible(LiveVoiceScope.GROUP, conversationID)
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
    private fun showNote(handle: StreamHandle, note: BitchatMessage) {
        if (!showsRecording(handle)) return
        val conversationID = requireNotNull((handle.key.scope as? LiveVoiceScopeFfi.Group)?.conversationId)
        AppStateStore.upsertPrivateMessage(
            conversationID,
            note.copy(timestamp = handle.message.timestamp),
            isVisible(LiveVoiceScope.GROUP, conversationID)
        )
    }

    /** Whether the row still plays the recording this stream is writing. */
    private fun showsRecording(handle: StreamHandle): Boolean {
        val conversationID = requireNotNull((handle.key.scope as? LiveVoiceScopeFfi.Group)?.conversationId)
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
        _activeTalkers.value = talkers.map {
            LiveTalker(
                peerID = it.key.peerId,
                nickname = it.nickname,
                scope = it.key.scope.toAndroidScope(),
                groupConversationID = (it.key.scope as? LiveVoiceScopeFfi.Group)?.conversationId
            )
        }
        _activePublicTalker.value = talkers
            .firstOrNull { it.key.scope is LiveVoiceScopeFfi.PublicMesh }
            ?.nickname
    }

    private fun canAutoplay(key: LiveVoiceKeyFfi): Boolean =
        LiveVoicePreferences.isEnabled(context) && appForeground &&
            isAudible(key.scope.toAndroidScope(), key.privateConversationID())

    private fun isAudible(scope: LiveVoiceScope, conversationID: String?): Boolean {
        val tuned = tunedScope ?: return isVisible(scope, conversationID)
        return tuned == scope && (scope == LiveVoiceScope.PUBLIC_MESH ||
            tunedPeerID.equals(conversationID, ignoreCase = true))
    }

    private fun isVisible(scope: LiveVoiceScope, conversationID: String?): Boolean =
        visibleScope == scope &&
            (scope == LiveVoiceScope.PUBLIC_MESH || visiblePeerID == conversationID)

    private fun liveDirectory(): File = File(context.cacheDir, "files/incoming").apply { mkdirs() }

    private fun LiveVoiceScopeFfi.toAndroidScope(): LiveVoiceScope = when (this) {
        LiveVoiceScopeFfi.DirectMessage -> LiveVoiceScope.DIRECT_MESSAGE
        LiveVoiceScopeFfi.PublicMesh -> LiveVoiceScope.PUBLIC_MESH
        is LiveVoiceScopeFfi.Group -> LiveVoiceScope.GROUP
    }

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
