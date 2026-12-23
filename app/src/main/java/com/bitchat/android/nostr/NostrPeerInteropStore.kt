package com.bitchat.android.nostr

import android.content.Context
import android.util.Log
import com.bitchat.android.services.AndroidConversationStorageCipher
import com.bitchat.android.services.ContactDirectory
import com.bitchat.android.services.ConversationStorageCipher
import com.bitchat.core.NostrPeerInteropState as CoreNostrPeerInteropState
import com.bitchat.core.NostrPeerWireMode as CoreNostrPeerWireMode
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.GeneralSecurityException
import java.util.concurrent.CountDownLatch
import javax.crypto.AEADBadTagException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Detected or preferred wire mode for a remote account-level Nostr public key.
 * Raw wire values match iOS `NostrPeerWireMode` byte-for-byte.
 */
enum class NostrPeerWireMode(val wireValue: String) {
    /** BitChat-native `bitchat1:` packet inside BitChat legacy `v2:` envelope. */
    BITCHAT_LEGACY_V2("bitchatLegacyV2"),

    /** BitChat-native `bitchat1:` packet inside standard NIP-44 v2 / NIP-17 envelope. */
    BITCHAT_NIP44_V2("bitchatNIP44v2"),

    /** Standard NIP-17 / NIP-44 v2 plaintext DM (Damus, Amethyst, Primal, 0xchat, etc.). */
    STANDARD_NIP17_PLAINTEXT("standardNIP17Plaintext");

    val usesStandardNip44: Boolean
        get() = this == BITCHAT_NIP44_V2 || this == STANDARD_NIP17_PLAINTEXT

    val expectsPlaintextRumor: Boolean
        get() = this == STANDARD_NIP17_PLAINTEXT

    internal fun toCore(): CoreNostrPeerWireMode = when (this) {
        BITCHAT_LEGACY_V2 -> CoreNostrPeerWireMode.BITCHAT_LEGACY_V2
        BITCHAT_NIP44_V2 -> CoreNostrPeerWireMode.BITCHAT_NIP44_V2
        STANDARD_NIP17_PLAINTEXT -> CoreNostrPeerWireMode.STANDARD_NIP17_PLAINTEXT
    }

    companion object {
        fun fromWireValue(value: String): NostrPeerWireMode? =
            entries.firstOrNull { it.wireValue == value }

        internal fun fromCore(mode: CoreNostrPeerWireMode): NostrPeerWireMode = when (mode) {
            CoreNostrPeerWireMode.BITCHAT_LEGACY_V2 -> BITCHAT_LEGACY_V2
            CoreNostrPeerWireMode.BITCHAT_NIP44_V2 -> BITCHAT_NIP44_V2
            CoreNostrPeerWireMode.STANDARD_NIP17_PLAINTEXT -> STANDARD_NIP17_PLAINTEXT
        }
    }
}

/**
 * Thread-safe, bounded, Keystore-encrypted registry of account-level Nostr peer wire modes,
 * account-DM virtual conversation aliases (`nostr_<16hex>` -> 64-hex pubkey), kind-10050
 * DM relay hints, and the rumor IDs of standard NIP-17 messages this device sent.
 *
 * State tracking, bounding, normalization, and v1 JSON serialization delegate to
 * `bitchat-core`; Android handles background file loading, Keystore encryption, and atomic moves.
 *
 * Geohash conversations are NEVER stored here.
 */
class NostrPeerInteropStore internal constructor(
    file: File? = null,
    cipher: ConversationStorageCipher? = null,
    private val nowSeconds: () -> Long = { System.currentTimeMillis() / 1000 }
) {
    companion object {
        private const val TAG = "NostrPeerInteropStore"
        const val MAX_TRACKED_PEERS = 1024
        const val MAX_RELAYS_PER_PEER = 8
        const val OWN_OUTGOING_RUMOR_RETENTION_SECONDS = 72L * 60 * 60
        const val MAX_OWN_OUTGOING_RUMORS = 4096

        private const val KEY_ALIAS = "bitchat_nostr_interop_v1"
        private const val STORAGE_DIR = "nostr_interop"
        private const val STORAGE_FILE = "peer_interop.bin"
        private val AAD_LABEL = "bitchat-nostr-interop/$STORAGE_FILE".toByteArray(Charsets.UTF_8)

        val shared: NostrPeerInteropStore = NostrPeerInteropStore()
    }

    private val lock = Any()
    private val core = CoreNostrPeerInteropState()

    private var storageFile: File? = file
    private var storageCipher: ConversationStorageCipher? = cipher

    /** Open while the sealed file is still being read; accessors wait on it. */
    @Volatile
    private var loadGate: CountDownLatch? = null

    init {
        if (file != null && cipher != null) {
            loadLocked()
        }
    }

    /**
     * Configures encrypted at-rest storage under `noBackupFilesDir/nostr_interop/peer_interop.bin`
     * and starts loading previously persisted entries on an I/O thread. Returns immediately.
     */
    fun initialize(context: Context) {
        val dir = File(context.applicationContext.noBackupFilesDir, STORAGE_DIR)
        startLoading(File(dir, STORAGE_FILE), AndroidConversationStorageCipher(KEY_ALIAS))
        ContactDirectory.accountDmPubkeyProvider = this::accountDmPubkey
    }

    /** Points the store at [file] and reads it through [runInBackground]. */
    internal fun startLoading(
        file: File,
        cipher: ConversationStorageCipher,
        runInBackground: (() -> Unit) -> Unit = { task ->
            CoroutineScope(SupervisorJob() + Dispatchers.IO).launch { task() }
        }
    ) {
        val gate = CountDownLatch(1)
        synchronized(lock) {
            storageFile = file
            storageCipher = cipher
            loadGate = gate
        }
        runInBackground {
            try {
                synchronized(lock) { loadLocked() }
            } finally {
                gate.countDown()
            }
        }
    }

    private fun awaitLoaded() {
        val gate = loadGate ?: return
        if (gate.count > 0L) gate.await()
    }

    fun recordMode(mode: NostrPeerWireMode, pubkeyHex: String) {
        awaitLoaded()
        synchronized(lock) {
            if (core.recordMode(mode.toCore(), pubkeyHex)) {
                persistLocked()
            }
        }
    }

    fun mode(pubkeyHex: String): NostrPeerWireMode? {
        awaitLoaded()
        synchronized(lock) {
            return core.mode(pubkeyHex)?.let(NostrPeerWireMode::fromCore)
        }
    }

    fun allModes(): Map<String, NostrPeerWireMode> {
        awaitLoaded()
        return synchronized(lock) {
            val result = LinkedHashMap<String, NostrPeerWireMode>()
            for (entry in core.allModes()) {
                result[entry.pubkey] = NostrPeerWireMode.fromCore(entry.mode)
            }
            result
        }
    }

    /** Remembers a standard NIP-17 rumor this device sent, so its echoed self-copy is ignored. */
    fun recordOwnOutgoingRumor(rumorId: String) {
        awaitLoaded()
        synchronized(lock) {
            if (core.recordOwnOutgoingRumor(rumorId, nowSeconds())) {
                persistLocked()
            }
        }
    }

    fun isOwnOutgoingRumor(rumorId: String): Boolean {
        awaitLoaded()
        return synchronized(lock) { core.isOwnOutgoingRumor(rumorId) }
    }

    /**
     * Records an account-mailbox virtual conversation key (`nostr_<16hex>` -> 64-hex pubkey).
     * Never call this for geohash DMs.
     */
    fun recordAccountDmAlias(convKey: String, pubkeyHex: String) {
        awaitLoaded()
        synchronized(lock) {
            if (core.recordAccountDmAlias(convKey, pubkeyHex)) {
                persistLocked()
            }
        }
    }

    /**
     * Resolves an account-mailbox virtual conversation key (`nostr_<16hex>`) to its 64-hex pubkey.
     * Callers must check `GeohashConversationRegistry.get(convKey)` first so geohash DMs stay isolated.
     */
    fun accountDmPubkey(convKey: String): String? {
        awaitLoaded()
        return synchronized(lock) { core.accountDmPubkey(convKey) }
    }

    fun recordDmRelays(relays: List<String>, pubkeyHex: String) {
        awaitLoaded()
        synchronized(lock) {
            if (core.recordDmRelays(relays, pubkeyHex)) {
                persistLocked()
            }
        }
    }

    fun dmRelays(pubkeyHex: String): List<String> {
        awaitLoaded()
        return synchronized(lock) { core.dmRelays(pubkeyHex) }
    }

    /**
     * Panic wipe: clears in-memory state, destroys the Android Keystore key, and deletes the
     * sealed file on disk. Returns `true` only when both key destruction and file removal succeed.
     */
    fun resetForPanic(): Boolean {
        // A load still in flight would otherwise restore the wiped entries afterwards.
        awaitLoaded()
        return synchronized(lock) { wipeLocked() }
    }

    private fun wipeLocked(): Boolean {
        core.clear()

        val cipher = storageCipher
        val file = storageFile
        val keyDestroyed = if (cipher != null) {
            runCatching { cipher.destroyKey() }.isSuccess
        } else {
            true
        }
        val filesDeleted = if (file != null) {
            listOf(file, File(file.path + ".tmp")).all { !it.exists() || it.delete() }
        } else {
            true
        }
        return keyDestroyed && filesDeleted
    }

    internal fun resetForTesting(
        file: File? = null,
        cipher: ConversationStorageCipher? = null
    ) = synchronized(lock) {
        core.clear()
        loadGate = null
        storageFile = file
        storageCipher = cipher
        if (file != null && cipher != null) {
            loadLocked()
        }
    }

    private fun loadLocked() {
        val file = storageFile ?: return
        val cipher = storageCipher ?: return
        if (!file.exists()) return

        val sealed = try {
            file.readBytes()
        } catch (e: IOException) {
            Log.w(TAG, "Unable to read sealed interop store: ${e.message}")
            return
        }

        val plaintext = try {
            cipher.decrypt(sealed, AAD_LABEL)
        } catch (_: AEADBadTagException) {
            Log.w(TAG, "Interop store authentication failed; ignoring corrupt file")
            return
        } catch (_: IllegalArgumentException) {
            Log.w(TAG, "Interop store envelope invalid; ignoring corrupt file")
            return
        } catch (e: Exception) {
            Log.w(TAG, "Interop store decryption unavailable: ${e.message}")
            return
        }

        try {
            if (!core.loadStorageJson(plaintext, nowSeconds())) {
                Log.w(TAG, "Failed to parse interop store payload")
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to parse interop store payload: ${e.message}")
        } finally {
            plaintext.fill(0)
        }
    }

    private fun persistLocked(): Boolean {
        val file = storageFile ?: return true
        val cipher = storageCipher ?: return true
        val temporary = File(file.path + ".tmp")

        val plaintext = core.encodeStorageJson()
        return try {
            val sealed = cipher.encrypt(plaintext, AAD_LABEL)
            file.parentFile?.mkdirs()
            FileOutputStream(temporary).use { output ->
                output.write(sealed)
                output.fd.sync()
            }
            try {
                Files.move(
                    temporary.toPath(),
                    file.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
            } catch (_: IOException) {
                Files.move(
                    temporary.toPath(),
                    file.toPath(),
                    StandardCopyOption.REPLACE_EXISTING
                )
            }
            true
        } catch (_: IOException) {
            temporary.delete()
            false
        } catch (_: GeneralSecurityException) {
            temporary.delete()
            false
        } catch (_: RuntimeException) {
            temporary.delete()
            false
        } finally {
            plaintext.fill(0)
        }
    }
}
