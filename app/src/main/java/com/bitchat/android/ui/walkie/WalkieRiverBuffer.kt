package com.bitchat.android.ui.walkie

import com.bitchat.core.WalkieRiverBufferFfi

/**
 * The recent past of one channel as a strip of fixed-width time columns, for the walkie-talkie's
 * shared waveform. Backed by `bitchat-core`'s [WalkieRiverBufferFfi].
 */
class WalkieRiverBuffer(
    val capacity: Int = DEFAULT_CAPACITY,
    val columnMs: Long = DEFAULT_COLUMN_MS
) {
    /** A stretch of one voice, oldest to newest column inclusive. */
    data class Run(val voice: Int, val oldestColumn: Long, val newestColumn: Long)

    private val core = WalkieRiverBufferFfi(capacity.coerceAtLeast(1).toUInt(), columnMs)

    /** The newest column recorded, or -1 before the first sample. */
    val newestColumn: Long
        get() = core.newestColumn()

    /** When anything was last audible, in the clock [record] is given. */
    val lastSoundMs: Long
        get() = core.lastSoundMs()

    fun voiceId(key: String): Int = core.voiceId(key)

    fun voiceKey(id: Int): String? = core.voiceKey(id)

    fun columnAt(timeMs: Long): Long = core.columnAt(timeMs)

    /** Moves the strip up to [nowMs], leaving every newly reached column silent. */
    fun advance(nowMs: Long) = core.advance(nowMs)

    /**
     * Records [voice] at [level] (0..1) at [timeMs], keeping the loudest level per column. A
     * time older than the whole strip is dropped; anything newer moves the strip forward.
     */
    fun record(timeMs: Long, voice: Int, level: Float) = core.record(timeMs, voice, level)

    /**
     * Records a voice that was audible all the way from [fromMs] to [toMs], filling every column in
     * between (at most [MAX_FILL_COLUMNS]), so a slow frame never leaves holes in a continuous voice.
     */
    fun recordSpan(fromMs: Long, toMs: Long, voice: Int, level: Float) =
        core.recordSpan(fromMs, toMs, voice, level)

    /** The voice in [column]'s first (0) or second (1) place, or [NONE]. */
    fun voiceAt(column: Long, place: Int): Int =
        core.voiceAt(column, place.coerceAtLeast(0).toUInt())

    fun levelAt(column: Long, place: Int): Float =
        core.levelAt(column, place.coerceAtLeast(0).toUInt())

    /**
     * Wipes [voice] from every column, as if it had never spoken: a take that was too short to
     * send leaves no trace. Whoever shared a column with it keeps their place.
     */
    fun erase(voice: Int) = core.erase(voice)

    /** True when nothing has been audible for [windowMs] before [nowMs]. */
    fun isQuiet(nowMs: Long, windowMs: Long): Boolean = core.isQuiet(nowMs, windowMs)

    /**
     * Each voice's stretches from the newest column back to [oldestColumn], newest first. Pauses
     * of up to [mergeGap] columns stay inside one stretch, so a sentence keeps one label.
     */
    fun runs(oldestColumn: Long, mergeGap: Int): List<Run> =
        core.runs(oldestColumn, mergeGap).map {
            Run(voice = it.voice, oldestColumn = it.oldestColumn, newestColumn = it.newestColumn)
        }

    companion object {
        const val NONE = -1
        const val DEFAULT_CAPACITY = 512
        const val DEFAULT_COLUMN_MS = 110L
        const val MAX_FILL_COLUMNS = 12
    }
}
