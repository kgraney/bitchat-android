package com.bitchat.android.sync

import android.content.Context
import android.util.Log
import com.bitchat.android.mesh.BroadcastPacketPolicy
import com.bitchat.android.protocol.BinaryProtocol
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.util.AppConstants
import com.bitchat.core.gossipArchiveDecode
import com.bitchat.core.gossipArchiveEncodeV2
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Bounded binary archive of fresh signed public broadcast MESSAGE packets (and, in v2, their
 * senders' latest signed ANNOUNCE packets) stored under [Context.getNoBackupFilesDir] so phone
 * clients retain up to 6 hours of verifiable public mesh history across process restarts without
 * backing it up to the cloud.
 *
 * Binary framing (`BCGA` v1/v2), packet filtering, byte-budget accounting, and freshness checks
 * are delegated to `bitchat-core`; Android owns atomic file persistence and wipe I/O.
 */
open class GossipMessageArchive constructor(
    private val file: File,
    private val maxPackets: Int = DEFAULT_MAX_PACKETS,
    private val maxTotalBytes: Int = DEFAULT_MAX_TOTAL_BYTES
) {
    data class ArchiveSnapshot(
        val messages: List<BitchatPacket>,
        val announcements: List<BitchatPacket> = emptyList()
    )

    constructor(context: Context) : this(defaultFile(context))

    private val lock = Any()

    /**
     * Loads fresh, signed public broadcast MESSAGE packets from disk. Truncated or corrupt
     * files/trailers are safely ignored without throwing.
     */
    open fun load(
        nowMs: Long = System.currentTimeMillis(),
        maxAgeMs: Long = BroadcastPacketPolicy.PUBLIC_MESSAGE_MAX_AGE_MS,
        maxFutureSkewMs: Long = BroadcastPacketPolicy.PUBLIC_PACKET_FUTURE_SKEW_MS
    ): List<BitchatPacket> = loadSnapshot(nowMs, maxAgeMs, maxFutureSkewMs).messages

    /**
     * Loads fresh, signed public broadcast MESSAGE packets and (for v2 archives) their senders'
     * signed ANNOUNCE packets from disk. Backward-compatible with v1 archives.
     */
    open fun loadSnapshot(
        nowMs: Long = System.currentTimeMillis(),
        maxAgeMs: Long = BroadcastPacketPolicy.PUBLIC_MESSAGE_MAX_AGE_MS,
        maxFutureSkewMs: Long = BroadcastPacketPolicy.PUBLIC_PACKET_FUTURE_SKEW_MS
    ): ArchiveSnapshot = synchronized(lock) {
        if (!file.exists()) return ArchiveSnapshot(emptyList(), emptyList())
        val length = try { file.length() } catch (_: Exception) { return ArchiveSnapshot(emptyList(), emptyList()) }
        if (length < HEADER_BYTES || length > maxTotalBytes.toLong() + MAX_OVERHEAD_BYTES) {
            return ArchiveSnapshot(emptyList(), emptyList())
        }
        val bytes = try {
            file.readBytes()
        } catch (e: IOException) {
            Log.w(TAG, "Failed to read gossip archive: ${e.message}")
            return ArchiveSnapshot(emptyList(), emptyList())
        }
        val decoded = gossipArchiveDecode(
            bytes = bytes,
            nowMs = nowMs.coerceAtLeast(0L).toULong(),
            maxAgeMs = maxAgeMs.coerceAtLeast(0L).toULong(),
            maxFutureSkewMs = maxFutureSkewMs.coerceAtLeast(0L).toULong(),
            maxPackets = maxPackets.coerceAtLeast(1).toUInt(),
            maxTotalBytes = maxTotalBytes.coerceAtLeast(1).toUInt()
        )
        ArchiveSnapshot(
            messages = decoded.messages.map(BinaryProtocol::fromCorePacket),
            announcements = decoded.announcements.map(BinaryProtocol::fromCorePacket)
        )
    }

    /**
     * Atomically writes the newest archivable (signed broadcast MESSAGE) packets within
     * [maxPackets] and [maxTotalBytes]. Writing an empty set removes the archive file cleanly.
     */
    open fun save(packets: List<BitchatPacket>): Boolean =
        saveSnapshot(ArchiveSnapshot(messages = packets, announcements = emptyList()))

    /**
     * Atomically writes the newest archivable signed broadcast MESSAGE packets together with
     * their senders' latest signed ANNOUNCE packets in v2 format within [maxPackets] and
     * [maxTotalBytes]. Writing an empty message set removes the archive file cleanly.
     */
    open fun saveSnapshot(snapshot: ArchiveSnapshot): Boolean = synchronized(lock) {
        val payloadBytes = gossipArchiveEncodeV2(
            messages = snapshot.messages.map(BinaryProtocol::toCorePacket),
            announcements = snapshot.announcements.map(BinaryProtocol::toCorePacket),
            maxPackets = maxPackets.coerceAtLeast(1).toUInt(),
            maxTotalBytes = maxTotalBytes.coerceAtLeast(1).toUInt()
        ) ?: return listOf(file, tempFile()).all { !it.exists() || it.delete() }

        val temporary = tempFile()
        return try {
            file.parentFile?.mkdirs()
            FileOutputStream(temporary).use { output ->
                output.write(payloadBytes)
                output.fd.sync()
            }
            moveAtomicallyWithFallback(temporary, file)
            true
        } catch (e: IOException) {
            Log.w(TAG, "Failed to persist gossip archive atomically: ${e.message}")
            temporary.delete()
            false
        } catch (e: RuntimeException) {
            Log.w(TAG, "Unexpected error persisting gossip archive: ${e.message}")
            temporary.delete()
            false
        }
    }

    /** Removes both the archive file and any temporary staging file. */
    open fun wipe(): Boolean = synchronized(lock) {
        listOf(file, tempFile()).all { !it.exists() || it.delete() }
    }

    private fun tempFile(): File = File(file.path + ".tmp")

    private fun moveAtomicallyWithFallback(source: File, destination: File) {
        try {
            Files.move(
                source.toPath(),
                destination.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(
                source.toPath(),
                destination.toPath(),
                StandardCopyOption.REPLACE_EXISTING
            )
        } catch (_: IOException) {
            Files.move(
                source.toPath(),
                destination.toPath(),
                StandardCopyOption.REPLACE_EXISTING
            )
        }
    }

    companion object {
        private const val TAG = "GossipMessageArchive"
        internal const val DIRECTORY_NAME = "sync"
        internal const val FILE_NAME = "public-messages.bin"
        internal const val DEFAULT_MAX_PACKETS = 500
        internal const val DEFAULT_MAX_TOTAL_BYTES = 4 * 1024 * 1024 // 4 MiB
        private const val MAX_OVERHEAD_BYTES = 64 * 1024
        private const val HEADER_BYTES = 4 + 1 + 4
        internal const val HISTORICAL_ANNOUNCE_GRACE_MS = AppConstants.Mesh.STALE_PEER_TIMEOUT_MS

        fun defaultFile(context: Context): File =
            File(File(context.noBackupFilesDir, DIRECTORY_NAME), FILE_NAME)

        fun wipeDefault(context: Context): Boolean =
            GossipMessageArchive(defaultFile(context)).wipe()
    }
}
