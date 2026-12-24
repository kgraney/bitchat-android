package com.bitchat.android.nostr

import android.app.Application
import android.content.SharedPreferences
import android.util.Log
import com.bitchat.core.GeoRelayEntry as CoreGeoRelayEntry
import com.bitchat.core.HeldRelayDirectoryRecord
import com.bitchat.core.RelayDirectoryErrorFfi
import com.bitchat.core.RemoteRelayDirectoryDecisionFfi
import com.bitchat.core.nostrCanonicalDirectoryRelayUrl
import com.bitchat.core.nostrDecideRemoteRelayDirectoryCsv
import com.bitchat.core.nostrRelayDirectoryHoldPeriodMs
import com.bitchat.core.nostrRelayDirectoryLivePolicy
import com.bitchat.core.nostrRelayDirectoryLocalPolicy
import com.bitchat.core.nostrSelectClosestRelays
import com.bitchat.core.nostrSelectClosestRelaysForGeohash
import com.bitchat.core.nostrValidateRelayDirectoryCsv
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import okhttp3.Request

/**
 * Loads relay coordinates from assets and provides nearest-relay lookup by geohash.
 */
object RelayDirectory {

    private const val TAG = "RelayDirectory"
    private const val ASSET_FILE_URL = "https://raw.githubusercontent.com/permissionlesstech/georelays/refs/heads/main/nostr_relays.csv"
    private const val ASSET_FILE = "nostr_relays.csv"
    private const val DOWNLOADED_FILE = "nostr_relays_latest.csv"
    private const val PREFS_NAME = "relay_directory_prefs"
    private const val KEY_LAST_UPDATE_MS = "last_update_ms"
    private const val HELD_FILE = "nostr_relays_held.csv"
    private const val KEY_HELD_SINCE_MS = "held_since_ms"
    internal const val MAX_CSV_BYTES = 512 * 1024
    private val ONE_DAY_MS = TimeUnit.DAYS.toMillis(1)
    /** How long a list that shares too little with ours must stay published before we adopt it. */
    internal val HOLD_PERIOD_MS = nostrRelayDirectoryHoldPeriodMs()

    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val httpClient: OkHttpClient
        get() = com.bitchat.android.net.OkHttpProvider.httpClient()

    data class RelayInfo(
        val url: String,
        val latitude: Double,
        val longitude: Double
    )

    @Volatile
    private var initialized: Boolean = false

    private val relays: MutableList<RelayInfo> = mutableListOf()
    private val relaysLock = Any()
    private val refreshListeners = java.util.concurrent.CopyOnWriteArrayList<() -> Unit>()

    fun addRefreshListener(listener: () -> Unit) {
        refreshListeners.addIfAbsent(listener)
    }

    fun removeRefreshListener(listener: () -> Unit) {
        refreshListeners.remove(listener)
    }

    private fun notifyRefreshed() {
        refreshListeners.forEach { listener ->
            runCatching { listener() }
        }
    }

    fun initialize(application: Application) {
        if (initialized) return
        synchronized(this) {
            if (initialized) return
            try {
                val downloaded = getDownloadedFile(application)
                val loadedFromDownloaded = if (downloaded.exists() && downloaded.canRead()) {
                    loadFromFile(downloaded, sourceLabel = "downloaded")
                } else {
                    false
                }

                if (!loadedFromDownloaded) {
                    loadFromAssets(application)
                }

                initialized = true

                // Single refresh coroutine: checks immediately if stale, then sleeps until the
                // next 24h boundary (or backs off exponentially on failure) instead of polling
                // every minute.
                startPeriodicRefresh(application)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to initialize RelayDirectory: ${e.message}")
            }
        }
    }

    /**
     * Return up to nRelays closest relay URLs to the geohash center via `bitchat-core`.
     */
    fun closestRelaysForGeohash(geohash: String, nRelays: Int): List<String> {
        val snapshot = synchronized(relaysLock) { relays.toList() }
        if (snapshot.isEmpty() || nRelays <= 0) return emptyList()
        val coreEntries = snapshot.map { CoreGeoRelayEntry(it.url, it.latitude, it.longitude) }
        val result = nostrSelectClosestRelaysForGeohash(coreEntries, geohash, nRelays.toUInt())
        if (result.isEmpty() && com.bitchat.android.geohash.Geohash.decodeToCenterOrNull(geohash) == null) {
            Log.e(TAG, "Failed to decode geohash")
        }
        return result
    }

    /**
     * Same distance order as iOS, with the host as the tie-break, after
     * `host` and `host:443` have been collapsed to one URL, computed in `bitchat-core`.
     */
    internal fun selectClosest(
        entries: List<RelayInfo>,
        lat: Double,
        lon: Double,
        count: Int
    ): List<String> {
        if (entries.isEmpty() || count <= 0) return emptyList()
        val coreEntries = entries.map { CoreGeoRelayEntry(it.url, it.latitude, it.longitude) }
        return nostrSelectClosestRelays(coreEntries, lat, lon, count.toUInt())
    }

    internal fun canonicalRelayUrl(raw: String): String = normalizeRelayUrl(raw)

    internal fun normalizeRelayUrl(raw: String): String = nostrCanonicalDirectoryRelayUrl(raw)

    // ===== Implementation details =====

    private fun getPrefs(application: Application): SharedPreferences =
        application.getSharedPreferences(PREFS_NAME, Application.MODE_PRIVATE)

    private fun getDownloadedFile(application: Application): File =
        File(application.filesDir, DOWNLOADED_FILE)

    private fun remainingUntilStaleMs(application: Application): Long {
        val last = getPrefs(application).getLong(KEY_LAST_UPDATE_MS, 0L)
        val elapsed = System.currentTimeMillis() - last
        return (ONE_DAY_MS - elapsed).coerceAtLeast(0L)
    }

    private fun startPeriodicRefresh(application: Application) {
        ioScope.launch {
            var consecutiveFailures = 0
            while (true) {
                val waitBeforeCheck = remainingUntilStaleMs(application)
                if (waitBeforeCheck > 0L) {
                    delay(waitBeforeCheck)
                }

                val ok = try {
                    if (com.bitchat.android.net.ArtiTorManager.getInstance().awaitSelectedRoute(30_000L)) {
                        fetchAndMaybeSwap(application)
                    } else {
                        false
                    }
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Log.w(TAG, "Periodic refresh encountered an error: ${e.message}")
                    false
                }

                if (ok) {
                    consecutiveFailures = 0
                } else {
                    consecutiveFailures = (consecutiveFailures + 1).coerceAtMost(6)
                    // Exponential backoff on failure (5m -> 15m -> 45m -> 2h -> 6h)
                    val retryDelayMs = when (consecutiveFailures) {
                        1 -> TimeUnit.MINUTES.toMillis(5)
                        2 -> TimeUnit.MINUTES.toMillis(15)
                        3 -> TimeUnit.MINUTES.toMillis(45)
                        4 -> TimeUnit.HOURS.toMillis(2)
                        else -> TimeUnit.HOURS.toMillis(6)
                    }
                    delay(retryDelayMs)
                }
            }
        }
    }

    private fun fetchAndMaybeSwap(application: Application): Boolean {
        return try {
            val tmpFile = File.createTempFile("relays_", ".csv", application.cacheDir)
            val ok = downloadToFile(ASSET_FILE_URL, tmpFile)
            if (!ok) {
                Log.w(TAG, "Failed to fetch latest relays; keeping current list (will fallback to bundled if none)")
                tmpFile.delete()
                return false
            }

            val csvBytes = FileInputStream(tmpFile).use { readBoundedBytes(it, MAX_CSV_BYTES) }
            if (csvBytes == null) {
                Log.w(TAG, "Downloaded relay CSV exceeded $MAX_CSV_BYTES byte ceiling; ignoring")
                tmpFile.delete()
                return false
            }
            val baseline = synchronized(relaysLock) { relays.toList() }
            val decision = decideRemoteCsv(
                csvBytes = csvBytes,
                trusted = listOf(baseline, bundledRelays(application)),
                held = loadHeldList(application),
                nowMs = System.currentTimeMillis()
            )
            val parsed = when (decision) {
                is RemoteDecision.Accept -> decision.relays
                is RemoteDecision.Hold -> {
                    Log.w(TAG, "Downloaded relay CSV differs too much from the current list; holding it")
                    saveHeldList(application, csvBytes, decision.sinceMs)
                    tmpFile.delete()
                    return false
                }
                RemoteDecision.Reject -> {
                    Log.w(TAG, "Downloaded relay CSV failed strict validation; keeping current list")
                    tmpFile.delete()
                    return false
                }
            }

            val dest = getDownloadedFile(application)
            val stagedDest = File(dest.parentFile, "$DOWNLOADED_FILE.tmp")
            FileOutputStream(stagedDest, false).use { output ->
                output.write(csvBytes)
                output.fd.sync()
            }
            if (!stagedDest.renameTo(dest)) {
                stagedDest.inputStream().use { input ->
                    FileOutputStream(dest, false).use { output ->
                        input.copyTo(output)
                    }
                }
                stagedDest.delete()
            }
            tmpFile.delete()

            val hash = fileSha256Hex(dest)
            val entries = parsed.size

            synchronized(relaysLock) {
                relays.clear()
                relays.addAll(parsed)
            }

            File(application.filesDir, HELD_FILE).delete()
            getPrefs(application).edit()
                .putLong(KEY_LAST_UPDATE_MS, System.currentTimeMillis())
                .remove(KEY_HELD_SINCE_MS)
                .apply()

            Log.i(TAG, "✅ Using downloaded relay list (${dest.absolutePath}), entries=$entries, sha256=$hash, updatedAtMs=${getPrefs(application).getLong(KEY_LAST_UPDATE_MS, 0L)}")
            notifyRefreshed()
            true
        } catch (e: Exception) {
            Log.w(TAG, "Failed to fetch and swap relay list: ${e.message}")
            false
        }
    }

    private fun downloadToFile(url: String, dest: File): Boolean {
        return try {
            val req = Request.Builder().url(url).get().build()
            httpClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) {
                    Log.w(TAG, "HTTP ${'$'}{resp.code} when fetching $url")
                    return false
                }
                val body = resp.body
                val contentLength = body.contentLength()
                if (contentLength > MAX_CSV_BYTES) {
                    Log.w(TAG, "Relay directory response Content-Length=$contentLength exceeds $MAX_CSV_BYTES bytes")
                    return false
                }
                FileOutputStream(dest).use { out ->
                    body.byteStream().use { input ->
                        val buffer = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val read = input.read(buffer)
                            if (read <= 0) break
                            total += read
                            if (total > MAX_CSV_BYTES) {
                                Log.w(TAG, "Relay directory download exceeded $MAX_CSV_BYTES bytes; aborting")
                                return false
                            }
                            out.write(buffer, 0, read)
                        }
                    }
                }
                true
            }
        } catch (e: Exception) {
            Log.w(TAG, "Download error: ${e.message}")
            false
        }
    }

    private fun loadFromFile(file: File, sourceLabel: String): Boolean {
        return try {
            val list = parseCsv(FileInputStream(file))
            if (list.isEmpty()) {
                Log.w(TAG, "${sourceLabel} relay CSV has 0 entries; ignoring")
                false
            } else {
                synchronized(relaysLock) {
                    relays.clear()
                    relays.addAll(list)
                }
                val hash = fileSha256Hex(file)
                Log.i(TAG, "📄 Loaded ${list.size} relay entries from ${sourceLabel} file (${file.absolutePath}), sha256=$hash")
                true
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed loading ${sourceLabel} relay file: ${e.message}")
            false
        }
    }

    private fun loadFromAssets(application: Application) {
        val list = try {
            parseCsv(application.assets.open(ASSET_FILE))
        } catch (e: Exception) {
            Log.e(TAG, "Failed to open asset $ASSET_FILE: ${e.message}")
            emptyList()
        }
        synchronized(relaysLock) {
            relays.clear()
            relays.addAll(list)
        }
        // Compute asset hash for logging
        val hash = try {
            application.assets.open(ASSET_FILE).use { input ->
                streamSha256Hex(input)
            }
        } catch (e: Exception) {
            "error:${'$'}{e.message}"
        }
        Log.i(TAG, "📦 Loaded ${list.size} relay entries from assets/$ASSET_FILE, sha256=$hash")
    }

    internal fun parseCsv(input: InputStream): List<RelayInfo> {
        val bytes = input.use { readBoundedBytes(it, MAX_CSV_BYTES) } ?: run {
            Log.w(TAG, "Relay directory CSV exceeded $MAX_CSV_BYTES byte ceiling")
            return emptyList()
        }
        return try {
            nostrValidateRelayDirectoryCsv(
                csvBytes = bytes,
                policy = nostrRelayDirectoryLocalPolicy(),
                baseline = null
            ).map {
                RelayInfo(url = it.url, latitude = it.latitude, longitude = it.longitude)
            }
        } catch (e: RelayDirectoryErrorFfi) {
            Log.w(TAG, "Rejected local relay directory CSV: $e")
            emptyList()
        }
    }

    internal fun validateRemoteCsv(
        csvBytes: ByteArray,
        baseline: List<RelayInfo>
    ): List<RelayInfo>? {
        val baselineCore = baseline
            .takeIf { it.isNotEmpty() }
            ?.map { CoreGeoRelayEntry(it.url, it.latitude, it.longitude) }
        return try {
            nostrValidateRelayDirectoryCsv(
                csvBytes = csvBytes,
                policy = nostrRelayDirectoryLivePolicy(),
                baseline = baselineCore
            ).map {
                RelayInfo(url = it.url, latitude = it.latitude, longitude = it.longitude)
            }
        } catch (e: RelayDirectoryErrorFfi) {
            Log.w(TAG, "Rejected remote relay directory CSV: $e")
            null
        }
    }

    /** A downloaded list waiting out [HOLD_PERIOD_MS], first seen at [sinceMs]. */
    internal data class HeldList(val relays: List<RelayInfo>, val sinceMs: Long)

    internal sealed interface RemoteDecision {
        data class Accept(val relays: List<RelayInfo>) : RemoteDecision
        data class Hold(val sinceMs: Long) : RemoteDecision
        data object Reject : RemoteDecision
    }

    /**
     * Relays come and go fast enough that a list a few weeks old fails the 50% anti-eclipse
     * retention against today's, and then against every later one. So a valid list that only fails
     * retention is held, and adopted once lists continuous with it were published for
     * [HOLD_PERIOD_MS]. A hijacked list would have to stay up unnoticed that long, while a sudden
     * swap still changes nothing.
     */
    internal fun decideRemoteCsv(
        csvBytes: ByteArray,
        trusted: List<List<RelayInfo>>,
        held: HeldList?,
        nowMs: Long
    ): RemoteDecision {
        val coreBaselines = trusted.map { list ->
            list.map { CoreGeoRelayEntry(it.url, it.latitude, it.longitude) }
        }
        val coreHeld = held?.let { h ->
            HeldRelayDirectoryRecord(
                relays = h.relays.map { CoreGeoRelayEntry(it.url, it.latitude, it.longitude) },
                sinceMs = h.sinceMs
            )
        }
        return when (
            val decision = nostrDecideRemoteRelayDirectoryCsv(
                csvBytes = csvBytes,
                policy = nostrRelayDirectoryLivePolicy(),
                baselines = coreBaselines,
                held = coreHeld,
                nowMs = nowMs,
                holdPeriodMs = HOLD_PERIOD_MS
            )
        ) {
            is RemoteRelayDirectoryDecisionFfi.Accept -> RemoteDecision.Accept(
                decision.relays.map { RelayInfo(it.url, it.latitude, it.longitude) }
            )
            is RemoteRelayDirectoryDecisionFfi.Hold -> RemoteDecision.Hold(decision.sinceMs)
            RemoteRelayDirectoryDecisionFfi.Reject -> RemoteDecision.Reject
        }
    }

    private fun bundledRelays(application: Application): List<RelayInfo> = try {
        parseCsv(application.assets.open(ASSET_FILE))
    } catch (_: java.io.IOException) {
        emptyList()
    }

    private fun loadHeldList(application: Application): HeldList? {
        val sinceMs = getPrefs(application).getLong(KEY_HELD_SINCE_MS, -1L)
        val file = File(application.filesDir, HELD_FILE)
        if (sinceMs < 0 || !file.exists()) return null
        return try {
            HeldList(parseCsv(FileInputStream(file)), sinceMs)
        } catch (_: java.io.IOException) {
            null
        }
    }

    private fun saveHeldList(application: Application, csvBytes: ByteArray, sinceMs: Long) {
        // Forget an earlier start first, so that a crash never pairs it with a list that does not
        // continue the one it was recorded for.
        val prefs = getPrefs(application)
        if (prefs.getLong(KEY_HELD_SINCE_MS, -1L) != sinceMs) {
            prefs.edit().remove(KEY_HELD_SINCE_MS).commit()
        }
        File(application.filesDir, HELD_FILE).writeBytes(csvBytes)
        prefs.edit().putLong(KEY_HELD_SINCE_MS, sinceMs).apply()
    }

    private fun readBoundedBytes(input: InputStream, maxBytes: Int): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val read = input.read(buf)
            if (read <= 0) break
            total += read
            if (total > maxBytes) return null
            out.write(buf, 0, read)
        }
        return out.toByteArray()
    }

    private fun fileSha256Hex(file: File): String = try {
        FileInputStream(file).use { input ->
            streamSha256Hex(input)
        }
    } catch (_: Exception) { "error" }

    private fun streamSha256Hex(input: InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(8192)
        var read: Int
        while (true) {
            read = input.read(buf)
            if (read <= 0) break
            digest.update(buf, 0, read)
        }
        val bytes = digest.digest()
        return bytes.joinToString("") { b ->
            val v = b.toInt() and 0xff
            val s = Integer.toHexString(v)
            if (s.length == 1) "0$s" else s
        }
    }
}
