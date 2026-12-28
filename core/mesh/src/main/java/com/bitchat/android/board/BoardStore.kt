package com.bitchat.android.board

import android.content.Context
import android.util.Log
import com.bitchat.android.protocol.BitchatPacket
import com.bitchat.android.util.dataFromHexString
import com.bitchat.android.util.hexEncodedString
import com.bitchat.core.BoardStore as CoreBoardStore
import com.bitchat.core.boardPostTimestampsAcceptable
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** What to do with a board packet after offering it to [BoardStore]. */
enum class BoardIngestResult {
    /** New. Also returned when a limit kept it out of this store: other devices may have room. */
    ACCEPTED,
    /** Already known, still worth relaying. */
    DUPLICATE,
    /** Expired, deleted or not credible. Must not be relayed. */
    REJECTED
}

/**
 * The notices this phone carries for the mesh, and the deletions it knows of, backed by shared
 * Rust `bitchat-core`'s [CoreBoardStore] state machine.
 *
 * Notices live for up to seven days, much longer than chat messages, so they are kept on disk and
 * offered to others through gossip sync until they expire. A deletion is kept until the notice it
 * deletes would have expired, or old copies would bring the notice back. Limits match iOS
 * `BoardStore`.
 *
 * Stores the signed packets as they were received: sync identifies a packet by its bytes, so every
 * carrier must pass on the same ones. The file is not encrypted, like [GossipMessageArchive],
 * because everything in it is public. It is excluded from backups.
 *
 * [GossipMessageArchive]: com.bitchat.android.sync.GossipMessageArchive
 */
class BoardStore internal constructor(
    private val file: File,
    private val clockMs: () -> Long = System::currentTimeMillis,
    ioScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
) {
    /** One packet as it is in the file. */
    private class SavedEntry(val packetBytes: ByteArray, val retainUntilMs: Long, val isOrphan: Boolean)

    private val lock = Any()
    private var isLoaded = false
    private val coreStore = CoreBoardStore()

    /** Held while the file is read or written. Always taken before [lock]. */
    private val fileLock = Any()
    private val saveRequests = Channel<Unit>(Channel.CONFLATED)

    private val _posts = MutableStateFlow<List<BoardPost>>(emptyList())

    /** Notices for every board, in no particular order. May contain expired ones until [prune]. */
    val posts: StateFlow<List<BoardPost>> = _posts.asStateFlow()

    init {
        ioScope.launch {
            synchronized(fileLock) { load() }
            for (request in saveRequests) save()
        }
    }

    /**
     * Offers a packet received from the mesh or made here. [wire] must be its decoded payload, with
     * a signature that has been checked.
     */
    fun ingest(@Suppress("UNUSED_PARAMETER") wire: BoardWire, packet: BitchatPacket): BoardIngestResult {
        synchronized(lock) {
            val rawPacket = packet.toBinaryData(padding = false) ?: return BoardIngestResult.REJECTED
            val req = JsonObject().apply {
                addProperty("op", "ingest_verified_raw_packet")
                addProperty("now_ms", clockMs().coerceAtLeast(0L))
                addProperty("raw_packet_hex", rawPacket.hexEncodedString())
            }
            val resp = command(req)
            if (!resp.get("ok").asBoolean) return BoardIngestResult.REJECTED
            val result = when (resp.get("result").asString) {
                "accepted" -> BoardIngestResult.ACCEPTED
                "duplicate" -> BoardIngestResult.DUPLICATE
                else -> BoardIngestResult.REJECTED
            }
            if (result == BoardIngestResult.ACCEPTED) {
                changedLocked(parsePosts(resp.getAsJsonArray("posts")))
            }
            return result
        }
    }

    /** Signed packets of all live notices and deletions, for gossip sync. */
    fun syncCandidates(): List<BitchatPacket> = synchronized(lock) {
        val req = JsonObject().apply {
            addProperty("op", "sync_candidates")
            addProperty("now_ms", clockMs().coerceAtLeast(0L))
        }
        val resp = command(req)
        if (!resp.get("ok").asBoolean) return emptyList()
        if (resp.get("pruned").asBoolean) {
            changedLocked(parsePosts(resp.getAsJsonArray("posts")))
        }
        resp.getAsJsonArray("packets_hex").mapNotNull { elem ->
            elem.asString.dataFromHexString()?.let(BitchatPacket::fromBinaryData)
        }
    }

    /** Drops what has expired. */
    fun prune() {
        synchronized(lock) {
            val req = JsonObject().apply {
                addProperty("op", "prune")
                addProperty("now_ms", clockMs().coerceAtLeast(0L))
            }
            val resp = command(req)
            if (resp.get("ok").asBoolean && resp.get("pruned").asBoolean) {
                changedLocked(parsePosts(resp.getAsJsonArray("posts")))
            }
        }
    }

    /** Panic wipe. Memory is clear on return; the file is deleted shortly after. */
    fun wipe() {
        synchronized(lock) {
            isLoaded = true
            val req = JsonObject().apply { addProperty("op", "wipe") }
            command(req)
            changedLocked(emptyList())
        }
    }

    private fun command(req: JsonObject): JsonObject =
        JsonParser.parseString(coreStore.commandJson(req.toString())).asJsonObject

    private fun changedLocked(currentPosts: List<BoardPost>) {
        _posts.value = currentPosts
        saveRequests.trySend(Unit)
    }

    private fun parsePosts(array: JsonArray?): List<BoardPost> {
        if (array == null) return emptyList()
        return array.mapNotNull { elem ->
            BoardWire.parseBoardPostJson(elem.asJsonObject)
        }
    }

    /** Merges the file into what has arrived since the process started. */
    private fun load() {
        val saved = try {
            readFile()
        } catch (e: IOException) {
            Log.w(TAG, "Could not read saved notices: ${e.javaClass.simpleName}")
            emptyList()
        }
        val entriesJson = JsonArray().apply {
            for (entry in saved) {
                add(
                    JsonObject().apply {
                        addProperty("raw_packet_hex", entry.packetBytes.hexEncodedString())
                        if (entry.retainUntilMs >= 0L) {
                            addProperty("retain_until_ms", entry.retainUntilMs)
                        }
                        addProperty("is_orphan", entry.isOrphan)
                    }
                )
            }
        }
        synchronized(lock) {
            if (isLoaded) return
            isLoaded = true
            val req = JsonObject().apply {
                addProperty("op", "restore_persisted")
                addProperty("now_ms", clockMs().coerceAtLeast(0L))
                add("entries", entriesJson)
            }
            val resp = command(req)
            val currentPosts = if (resp.get("ok").asBoolean) {
                parsePosts(resp.getAsJsonArray("posts"))
            } else {
                emptyList()
            }
            changedLocked(currentPosts)
        }
    }

    private fun readFile(): List<SavedEntry> {
        if (!file.exists() || file.length() > MAX_FILE_BYTES) return emptyList()
        val entries = ArrayList<SavedEntry>()
        val bytes = file.readBytes()
        DataInputStream(ByteArrayInputStream(bytes)).use { input ->
            if (input.available() < 5 || input.readInt() != MAGIC || input.readByte() != VERSION) return emptyList()
            while (input.available() >= ENTRY_HEADER_BYTES) {
                val retainUntilMs = input.readLong()
                val isOrphan = input.readBoolean()
                val length = input.readInt()
                if (length !in 1..input.available()) break
                entries.add(SavedEntry(ByteArray(length).also(input::readFully), retainUntilMs, isOrphan))
            }
        }
        return entries
    }

    private fun save() = synchronized(fileLock) {
        val entries = synchronized(lock) {
            val req = JsonObject().apply { addProperty("op", "export_persisted") }
            val resp = command(req)
            if (!resp.get("ok").asBoolean) {
                emptyList()
            } else {
                resp.getAsJsonArray("entries").mapNotNull { elem ->
                    val obj = elem.asJsonObject
                    val raw = obj.get("raw_packet_hex").asString.dataFromHexString() ?: return@mapNotNull null
                    val retainUntilMs = obj.get("retain_until_ms").asBigInteger
                        .min(BigInteger.valueOf(Long.MAX_VALUE))
                        .toLong()
                    val isOrphan = obj.get("is_orphan").asBoolean
                    SavedEntry(raw, retainUntilMs, isOrphan)
                }
            }
        }
        val temporary = File("${file.path}.tmp")
        try {
            if (entries.isEmpty()) {
                Files.deleteIfExists(temporary.toPath())
                Files.deleteIfExists(file.toPath())
                return
            }
            val bytes = ByteArrayOutputStream()
            DataOutputStream(bytes).use { output ->
                output.writeInt(MAGIC)
                output.writeByte(VERSION.toInt())
                for (entry in entries) {
                    output.writeLong(entry.retainUntilMs)
                    output.writeBoolean(entry.isOrphan)
                    output.writeInt(entry.packetBytes.size)
                    output.write(entry.packetBytes)
                }
            }
            file.parentFile?.mkdirs()
            FileOutputStream(temporary).use { output ->
                output.write(bytes.toByteArray())
                output.fd.sync()
            }
            Files.move(temporary.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
            Unit
        } catch (e: IOException) {
            Log.w(TAG, "Could not save notices: ${e.javaClass.simpleName}")
            temporary.delete()
            Unit
        }
    }

    companion object {
        private const val TAG = "BoardStore"
        const val MAX_POSTS = 200
        const val MAX_POSTS_PER_AUTHOR = 5
        internal const val MAX_ORPHAN_TOMBSTONES = 100
        internal const val MAX_ORPHAN_TOMBSTONES_PER_AUTHOR = 5
        /** How far ahead of ours an author's clock may be. */
        internal const val CLOCK_SKEW_MS = 60 * 60 * 1000L

        private const val MAGIC = 0x42434E42 // "BCNB"
        private const val VERSION: Byte = 1
        /** When it can be forgotten, whether it is an orphan, and how long the packet is. */
        private const val ENTRY_HEADER_BYTES = Long.SIZE_BYTES + 1 + Int.SIZE_BYTES
        private const val MAX_FILE_BYTES = 4 * 1024 * 1024L

        fun open(context: Context): BoardStore =
            BoardStore(File(File(context.noBackupFilesDir, "board"), "notices.bin"))

        /** Whether [post] has not expired and its times are possible, verified by `bitchat-core`. */
        internal fun isCredible(post: BoardPost, nowMs: Long): Boolean =
            boardPostTimestampsAcceptable(
                createdAtMs = post.createdAtMs,
                expiresAtMs = post.expiresAtMs,
                nowMs = nowMs.coerceAtLeast(0L).toULong()
            )
    }
}
