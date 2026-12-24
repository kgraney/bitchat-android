package com.bitchat.android.net

import okhttp3.ConnectionPool
import okhttp3.OkHttpClient
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Centralized OkHttp provider to ensure all network traffic honors Tor settings.
 */
object OkHttpProvider {
    enum class Route {
        DIRECT,
        TOR
    }

    data class RoutedClient(
        val client: OkHttpClient,
        val route: Route
    )

    private const val MAX_ISOLATED_WS_CLIENTS = 32

    private val httpClientRef = AtomicReference<RoutedClient?>(null)
    private val wsClientRef = AtomicReference<OkHttpClient?>(null)
    private val isolatedWsClients = LinkedHashMap<String, OkHttpClient>(16, 0.75f, true)
    private val clientLock = Any()

    fun reset() {
        val evictedPools = mutableListOf<ConnectionPool>()
        synchronized(clientLock) {
            httpClientRef.set(null)
            wsClientRef.set(null)
            isolatedWsClients.values.forEach { evictedPools.add(it.connectionPool) }
            isolatedWsClients.clear()
        }
        evictedPools.forEach { pool ->
            try {
                pool.evictAll()
            } catch (_: Throwable) {
            }
        }
    }

    fun httpClient(): OkHttpClient = routedHttpClient().client

    /**
     * Returns the client and the route it was actually built with as one snapshot.
     *
     * The selected Tor mode can change while an existing client is still cached. Consumers that
     * key cooldowns by network identity must use this value rather than re-reading the preference.
     */
    fun routedHttpClient(): RoutedClient {
        httpClientRef.get()?.let { return it }
        return synchronized(clientLock) {
            httpClientRef.get() ?: run {
                val (builder, route) = baseBuilderForCurrentProxy()
                val client = builder
                    .callTimeout(15, TimeUnit.SECONDS)
                    .connectTimeout(10, TimeUnit.SECONDS)
                    .readTimeout(15, TimeUnit.SECONDS)
                    .build()
                RoutedClient(client, route).also(httpClientRef::set)
            }
        }
    }

    internal const val WEBSOCKET_PING_INTERVAL_SECONDS = 45L

    fun webSocketClient(): OkHttpClient {
        wsClientRef.get()?.let { return it }
        return synchronized(clientLock) {
            wsClientRef.get() ?: buildBaseWebSocketClientLocked().also(wsClientRef::set)
        }
    }

    /**
     * Returns a WebSocket [OkHttpClient] with an independent [ConnectionPool] scoped to
     * [isolationKey] (for example `nostr-dm`, `nostr-feed`, `nostr-geo:<cell>`, `nostr-courier`).
     *
     * Sharing the base client's [okhttp3.Dispatcher] avoids unbounded thread-pool growth across
     * geohash switches while ensuring distinct relay isolation contexts never reuse TCP/TLS
     * connections. Note: Android's bundled Arti JNI SOCKS5 listener (`tools/arti-build/src/lib.rs`)
     * currently negotiates no-auth SOCKS5 (`0x00`), so per-context pool isolation is applied here
     * without forcing RFC 1929 credentials that Arti would reject.
     */
    fun webSocketClient(isolationKey: String?): OkHttpClient {
        val normalizedKey = isolationKey?.trim().orEmpty()
        if (normalizedKey.isEmpty()) {
            return webSocketClient()
        }
        var evictedPool: ConnectionPool? = null
        val client = synchronized(clientLock) {
            isolatedWsClients[normalizedKey]?.let { return it }
            val base = wsClientRef.get() ?: buildBaseWebSocketClientLocked().also(wsClientRef::set)
            val isolated = base.newBuilder()
                .connectionPool(ConnectionPool())
                .build()
            isolatedWsClients[normalizedKey] = isolated
            if (isolatedWsClients.size > MAX_ISOLATED_WS_CLIENTS) {
                val eldest = isolatedWsClients.entries.iterator()
                if (eldest.hasNext()) {
                    val removed = eldest.next()
                    if (removed.key != normalizedKey) {
                        evictedPool = removed.value.connectionPool
                        eldest.remove()
                    }
                }
            }
            isolated
        }
        evictedPool?.let { pool ->
            try {
                pool.evictAll()
            } catch (_: Throwable) {
            }
        }
        return client
    }

    private fun buildBaseWebSocketClientLocked(): OkHttpClient {
        val (builder, route) = baseBuilderForCurrentProxy()
        val connectTimeoutSec = if (route == Route.TOR) 20L else 10L
        return builder
            .connectTimeout(connectTimeoutSec, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.SECONDS)
            .writeTimeout(10, TimeUnit.SECONDS)
            // Periodic RFC 6455 pings detect silently dead NAT/Tor sockets in background.
            .pingInterval(WEBSOCKET_PING_INTERVAL_SECONDS, TimeUnit.SECONDS)
            .build()
    }

    private fun baseBuilderForCurrentProxy(): Pair<OkHttpClient.Builder, Route> {
        val builder = OkHttpClient.Builder()
        val torProvider = ArtiTorManager.getInstance()
        val socks: InetSocketAddress? = torProvider.currentSocksAddress()
        // If a SOCKS address is defined, always use it. TorProvider sets this as soon as Tor mode is ON,
        // even before bootstrap, to prevent any direct connections from occurring.
        if (socks != null) {
            val proxy = Proxy(Proxy.Type.SOCKS, socks)
            builder.proxy(proxy)
        }
        return builder to if (socks == null) Route.DIRECT else Route.TOR
    }
}
