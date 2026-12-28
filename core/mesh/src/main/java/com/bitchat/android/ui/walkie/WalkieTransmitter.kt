package com.bitchat.android.ui.walkie

import com.bitchat.android.features.voice.VoiceRecorder
import com.bitchat.core.WalkieTransmitOutcomeFfi
import com.bitchat.core.WalkieTransmitPhaseFfi
import com.bitchat.core.WalkieTransmitterFsmFfi
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File

/** Metadata for a completed walkie-talkie recording passed to [WalkieTransmitter]'s clip callback. */
data class WalkieRecordedClip(
    val filePath: String,
    val burstIDHex: String?,
    val durationMs: Long,
    val streamedLiveOverMesh: Boolean
)

/** The capture side of one hold. [VoiceRecorder] in the app; a fake in tests. */
interface WalkieRecorder {
    /** True when audio streams to listeners while it is captured. Valid after [start]. */
    val isLive: Boolean
    val burstIDHex: String? get() = null
    val lastDurationMs: Long get() = 0L
    val streamedLiveOverMesh: Boolean get() = isLive
    fun start(): File?
    fun pollAmplitude(): Int
    fun stop(canceled: Boolean): File?
}

fun VoiceRecorder.asWalkieRecorder(): WalkieRecorder = object : WalkieRecorder {
    override val isLive: Boolean get() = this@asWalkieRecorder.isLive
    override val burstIDHex: String? get() = this@asWalkieRecorder.burstIDHex
    override val lastDurationMs: Long get() = this@asWalkieRecorder.lastDurationMs
    override val streamedLiveOverMesh: Boolean get() = this@asWalkieRecorder.streamedLiveOverMesh
    override fun start(): File? = this@asWalkieRecorder.start()
    override fun pollAmplitude(): Int = this@asWalkieRecorder.pollAmplitude()
    override fun stop(canceled: Boolean): File? = this@asWalkieRecorder.stop(canceled)
}

sealed interface WalkieTransmitState {
    data object Idle : WalkieTransmitState

    /** Pressed; the microphone is opening. */
    data object Starting : WalkieTransmitState

    data class OnAir(val startedAtMs: Long, val isLive: Boolean) : WalkieTransmitState

    /** Released; the short tail is being captured before the note is sealed and sent. */
    data class Sending(val isLive: Boolean) : WalkieTransmitState
}

enum class WalkieOutcome {
    SENT,

    /** Sent automatically because the hold reached [WalkieTalkieRules.MAX_TRANSMISSION_MS]. */
    SENT_AT_LIMIT,
    CANCELED,
    TOO_SHORT,
    FAILED
}

/**
 * One press-and-hold transmission at a time: opens the recorder on press, meters it while held,
 * and on release either seals and sends the note or throws it away.
 *
 * State transitions, minimum-hold gating, tail policy, and outcome classification are delegated
 * to `bitchat-core`'s [WalkieTransmitterFsmFfi].
 */
class WalkieTransmitter(
    private val scope: CoroutineScope,
    private val recorderFactory: () -> WalkieRecorder,
    private val onSend: (filePath: String) -> Unit = {},
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val clock: () -> Long = System::currentTimeMillis,
    private val meterIntervalMs: Long = 50L,
    private val onSendClip: ((WalkieRecordedClip) -> Unit)? = null
) {
    private val fsm = WalkieTransmitterFsmFfi()

    private val _state = MutableStateFlow<WalkieTransmitState>(WalkieTransmitState.Idle)
    val state: StateFlow<WalkieTransmitState> = _state.asStateFlow()

    private val _micLevel = MutableStateFlow(0f)
    /** Microphone loudness while on air, 0..1. */
    val micLevel: StateFlow<Float> = _micLevel.asStateFlow()

    private val _outcomes = MutableSharedFlow<WalkieOutcome>(extraBufferCapacity = 8)
    val outcomes: SharedFlow<WalkieOutcome> = _outcomes.asSharedFlow()

    /** Completed with `true` to cancel, `false` to send. */
    private var release: CompletableDeferred<Boolean>? = null

    /** Starts a transmission. Returns false when one is already in progress. */
    fun press(): Boolean {
        if (!fsm.press()) return false
        val signal = CompletableDeferred<Boolean>()
        release = signal
        _state.value = fsm.phase().toAndroid()
        scope.launch { transmit(signal) }
        return true
    }

    /** Ends the current hold. Safe to call when nothing is on air. */
    fun release(cancel: Boolean) {
        release?.complete(cancel)
    }

    private suspend fun transmit(signal: CompletableDeferred<Boolean>) {
        val recorder = runCatching(recorderFactory).getOrNull()
        if (recorder == null) {
            finish(fsm.onStartFailed().toAndroid())
            return
        }
        var stopped = false
        try {
            val file = withContext(ioDispatcher) { runCatching { recorder.start() }.getOrNull() }
            if (file == null) {
                stopped = true
                withContext(NonCancellable + ioDispatcher) { runCatching { recorder.stop(canceled = true) } }
                finish(fsm.onStartFailed().toAndroid())
                return
            }
            val startedAt = clock().coerceAtLeast(0L)
            fsm.onStarted(startedAt.toULong(), recorder.isLive)
            _state.value = fsm.phase().toAndroid()

            val meter = scope.launch {
                while (isActive) {
                    _micLevel.value = WalkieTalkieRules.micLevel(
                        runCatching { recorder.pollAmplitude() }.getOrDefault(0)
                    )
                    delay(meterIntervalMs)
                }
            }
            // null: the hold ran into the cap and is sent as it stands.
            val cancel = withTimeoutOrNull(WalkieTalkieRules.MAX_TRANSMISSION_MS) { signal.await() }
            val plan = fsm.evaluateRelease(cancel, clock().coerceAtLeast(0L).toULong())
            if (!plan.discard) {
                _state.value = fsm.phase().toAndroid()
                delay(plan.captureTailMs.toLong())
            }
            meter.cancel()
            _micLevel.value = 0f

            stopped = true
            // Discarded holds stop as canceled, so live listeners get the cancel and no note follows.
            val result = withContext(NonCancellable + ioDispatcher) {
                runCatching { recorder.stop(canceled = plan.discard) }.getOrNull()
            }
            val decision = fsm.finishStop(
                cancel = cancel,
                tooShort = plan.tooShort,
                hasFile = result != null,
                recorderDurationMs = recorder.lastDurationMs.coerceAtLeast(0L).toULong(),
                nowMs = clock().coerceAtLeast(0L).toULong()
            )
            if (decision.shouldSend) {
                val clip = WalkieRecordedClip(
                    filePath = result!!.absolutePath,
                    burstIDHex = recorder.burstIDHex,
                    durationMs = decision.effectiveDurationMs.toLong(),
                    streamedLiveOverMesh = recorder.streamedLiveOverMesh
                )
                onSendClip?.invoke(clip) ?: onSend(clip.filePath)
            } else {
                result?.let { runCatching { it.delete() } }
            }
            finish(decision.outcome.toAndroid())
        } finally {
            if (!stopped) {
                // The hosting scope went away mid-hold: close the microphone and drop the audio.
                fsm.abort()
                _micLevel.value = 0f
                _state.value = WalkieTransmitState.Idle
                release = null
                withContext(NonCancellable + ioDispatcher) {
                    runCatching { recorder.stop(canceled = true)?.delete() }
                }
            }
        }
    }

    private fun finish(outcome: WalkieOutcome) {
        release = null
        _state.value = fsm.phase().toAndroid()
        _outcomes.tryEmit(outcome)
    }

    private fun WalkieTransmitPhaseFfi.toAndroid(): WalkieTransmitState = when (this) {
        WalkieTransmitPhaseFfi.Idle -> WalkieTransmitState.Idle
        WalkieTransmitPhaseFfi.Starting -> WalkieTransmitState.Starting
        is WalkieTransmitPhaseFfi.OnAir -> WalkieTransmitState.OnAir(
            startedAtMs = startedAtMs.toLong(),
            isLive = isLive
        )
        is WalkieTransmitPhaseFfi.Sending -> WalkieTransmitState.Sending(isLive = isLive)
    }

    private fun WalkieTransmitOutcomeFfi.toAndroid(): WalkieOutcome = when (this) {
        WalkieTransmitOutcomeFfi.SENT -> WalkieOutcome.SENT
        WalkieTransmitOutcomeFfi.SENT_AT_LIMIT -> WalkieOutcome.SENT_AT_LIMIT
        WalkieTransmitOutcomeFfi.CANCELED -> WalkieOutcome.CANCELED
        WalkieTransmitOutcomeFfi.TOO_SHORT -> WalkieOutcome.TOO_SHORT
        WalkieTransmitOutcomeFfi.FAILED -> WalkieOutcome.FAILED
    }
}
