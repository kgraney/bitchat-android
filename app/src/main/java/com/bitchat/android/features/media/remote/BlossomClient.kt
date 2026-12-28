package com.bitchat.android.features.media.remote

import com.bitchat.android.features.media.remote.RemoteMediaException.Reason
import com.bitchat.android.net.ArtiTorManager
import com.bitchat.android.net.OkHttpProvider
import com.bitchat.android.net.PublicInternet
import com.bitchat.core.BlossomMediaPool
import com.bitchat.core.BlossomServerPool
import com.bitchat.core.NostrException
import com.bitchat.core.blossomBuildUploadAuthHeader
import com.bitchat.core.blossomDefaultPublicMediaServers
import com.bitchat.core.blossomDefaultServers
import com.bitchat.core.blossomParseUploadResponse
import com.bitchat.core.blossomResolveUploadTargets
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.Call
import okhttp3.Callback
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.Response
import okio.BufferedSink
import java.io.IOException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resumeWithException

/**
 * Stores and fetches opaque blobs on public Blossom servers (BUD-01, BUD-02).
 *
 * Every request uses the shared Tor-aware client and waits for Tor when it is enabled, so nothing
 * here can fall back to a direct connection.
 */
internal class BlossomClient(
    private val servers: List<String> = DEFAULT_SERVERS,
    private val sharedHttpClient: () -> OkHttpClient = OkHttpProvider::httpClient,
    private val awaitRoute: suspend () -> Boolean = {
        ArtiTorManager.getInstance().awaitSelectedRoute(ROUTE_TIMEOUT_MS)
    },
    private val validateUrl: (String) -> HttpUrl? = { PublicInternet.httpsUrl(it) },
    private val dns: Dns = PublicInternet.dns,
    private val contentType: String = OCTET_STREAM_CONTENT_TYPE,
    private val isCustomServer: Boolean = false
) {
    /** Shared cooldown & sticky-server ordering delegated to `bitchat-core`. */
    private val serverPool = BlossomServerPool.withDefaults()
    private val uploadMediaType = contentType.toMediaType()

    /** Clears sticky last-working Blossom server and cooldown state on panic wipe. */
    fun resetForPanic() {
        serverPool.resetForPanic()
    }

    /** Uploads [blob] to the first server that accepts it and returns its download URL. */
    suspend fun upload(
        blob: ByteArray,
        sha256: String,
        onProgress: (sentBytes: Long) -> Unit
    ): String {
        val http = httpClient()
        var lastError: IOException? = null
        val candidates = serverPool.orderedCandidates(
            baseUrls = servers,
            contentType = contentType,
            isCustomServer = isCustomServer,
            preferLastWorking = true,
            nowSecs = System.currentTimeMillis() / 1000L
        )
        for (server in candidates) {
            try {
                return uploadTo(http, server, blob, sha256, onProgress).also {
                    serverPool.recordSuccess(server, contentType, isCustomServer = isCustomServer)
                }
            } catch (error: IOException) {
                serverPool.recordFailure(
                    baseUrl = server,
                    contentType = contentType,
                    isCustomServer = isCustomServer,
                    nowSecs = System.currentTimeMillis() / 1000L
                )
                lastError = error
            }
        }
        throw RemoteMediaException(Reason.SERVER_UNREACHABLE, lastError)
    }

    suspend fun download(url: String, maxBytes: Int): ByteArray {
        val http = httpClient()
        var target = validateUrl(url) ?: throw RemoteMediaException(Reason.FAILED_SAFETY_CHECK)
        // Servers may redirect to a CDN. Each hop is validated here because OkHttp would not.
        repeat(MAX_REDIRECTS + 1) {
            val request = Request.Builder().url(target).build()
            val result = try {
                http.execute(request) { response -> readDownload(response, maxBytes) }
            } catch (error: RemoteMediaException) {
                throw error
            } catch (error: IOException) {
                throw RemoteMediaException(Reason.SERVER_UNREACHABLE, error)
            }
            when (result) {
                is Download.Body -> return result.bytes
                is Download.Redirect -> target = result.target
            }
        }
        throw RemoteMediaException(Reason.SERVER_UNREACHABLE)
    }

    private sealed interface Download {
        class Body(val bytes: ByteArray) : Download
        class Redirect(val target: HttpUrl) : Download
    }

    private fun readDownload(response: Response, maxBytes: Int): Download = when {
        response.isRedirect -> {
            val location = response.header("Location")?.let(response.request.url::resolve)
            Download.Redirect(
                location?.let { validateUrl(it.toString()) }
                    ?: throw RemoteMediaException(Reason.FAILED_SAFETY_CHECK)
            )
        }
        response.code == 404 || response.code == 410 ->
            throw RemoteMediaException(Reason.NO_LONGER_AVAILABLE)
        !response.isSuccessful -> throw RemoteMediaException(Reason.SERVER_UNREACHABLE)
        else -> Download.Body(
            response.readAtMost(maxBytes)
                ?: throw RemoteMediaException(Reason.FAILED_SAFETY_CHECK)
        )
    }

    private suspend fun uploadTo(
        http: OkHttpClient,
        server: String,
        blob: ByteArray,
        sha256: String,
        onProgress: (Long) -> Unit
    ): String {
        val request = Request.Builder()
            .url("$server/upload")
            .header("Authorization", uploadAuthorization(sha256))
            .put(BlobBody(blob, uploadMediaType, onProgress))
            .build()
        return http.execute(request) { response ->
            if (!response.isSuccessful) throw IOException("HTTP ${response.code}")
            val bodyBytes = response.readAtMost(MAX_UPLOAD_RESPONSE_BYTES)
                ?: throw IOException("Oversized server response")
            val url = try {
                blossomParseUploadResponse(bodyBytes, sha256)
            } catch (error: NostrException) {
                throw IOException(error.message ?: "Invalid server response", error)
            }
            url.takeIf { validateUrl(it) != null }
                ?: throw IOException("Server returned no usable URL")
        }
    }

    /**
     * Signed with a single-use ephemeral key via `bitchat-core`. Servers require a signature,
     * but must not learn the user's Nostr identity or be able to link two uploads.
     */
    private fun uploadAuthorization(sha256: String): String = try {
        blossomBuildUploadAuthHeader(sha256, System.currentTimeMillis() / 1000L)
    } catch (error: NostrException) {
        throw IOException("Failed to build Blossom authorization", error)
    }

    private suspend fun httpClient(): OkHttpClient {
        if (!awaitRoute()) throw RemoteMediaException(Reason.TOR_NOT_READY)
        return sharedHttpClient().newBuilder()
            .followRedirects(false)
            .followSslRedirects(false)
            .dns(dns)
            .connectTimeout(IDLE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .readTimeout(IDLE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .writeTimeout(IDLE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .callTimeout(CALL_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .build()
    }

    private class BlobBody(
        private val blob: ByteArray,
        private val mediaType: okhttp3.MediaType,
        private val onProgress: (Long) -> Unit
    ) : RequestBody() {
        override fun contentType() = mediaType
        override fun contentLength() = blob.size.toLong()
        override fun writeTo(sink: BufferedSink) {
            var offset = 0
            while (offset < blob.size) {
                val count = minOf(UPLOAD_CHUNK_BYTES, blob.size - offset)
                sink.write(blob, offset, count)
                sink.flush()
                offset += count
                onProgress(offset.toLong())
            }
        }
    }

    companion object {
        /** Public servers known to accept `application/octet-stream`. Same list and order as iOS. */
        val DEFAULT_SERVERS: List<String> by lazy { blossomDefaultServers() }
        /** Public servers for unencrypted Place Feed media (e.g. `image/jpeg`). Same list as iOS. */
        val PUBLIC_MEDIA_SERVERS: List<String> by lazy { blossomDefaultPublicMediaServers() }

        /** Creates a Tor-aware client targeting `bitchat-core`'s public media Blossom server pool. */
        fun forPublicMedia(
            contentType: String = "image/jpeg",
            customServer: String? = null,
            allowOnion: Boolean = false
        ): BlossomClient {
            val targets = blossomResolveUploadTargets(
                customServerUrl = customServer,
                pool = BlossomMediaPool.PUBLIC_MEDIA,
                allowOnion = allowOnion
            )
            return BlossomClient(
                servers = targets.servers,
                validateUrl = { PublicInternet.httpsUrl(it, allowOnion = allowOnion) },
                contentType = contentType,
                isCustomServer = targets.isCustomServer
            )
        }

        private const val OCTET_STREAM_CONTENT_TYPE = "application/octet-stream"
        private const val MAX_REDIRECTS = 3
        private const val MAX_UPLOAD_RESPONSE_BYTES = 64 * 1024
        private const val UPLOAD_CHUNK_BYTES = 16 * 1024
        private const val ROUTE_TIMEOUT_MS = 45_000L
        private const val IDLE_TIMEOUT_SECONDS = 45L
        private const val CALL_TIMEOUT_SECONDS = 5 * 60L
    }
}

/** Reads the whole body, or returns null if it is longer than [maxBytes]. */
private fun Response.readAtMost(maxBytes: Int): ByteArray? {
    val source = body.source()
    if (source.request(maxBytes + 1L)) return null
    return source.readByteArray()
}

/** Runs the call without blocking, reads the response off the main thread, and cancels with the coroutine. */
private suspend fun <T> OkHttpClient.execute(request: Request, read: (Response) -> T): T =
    suspendCancellableCoroutine { continuation ->
        val call = newCall(request)
        continuation.invokeOnCancellation { call.cancel() }
        call.enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) = continuation.resumeWithException(e)
            override fun onResponse(call: Call, response: Response) =
                continuation.resumeWith(runCatching { response.use(read) })
        })
    }
