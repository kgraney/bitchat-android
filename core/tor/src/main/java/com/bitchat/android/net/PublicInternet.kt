package com.bitchat.android.net

import com.bitchat.core.nostrValidateRemoteHttpsUrl
import com.bitchat.core.nostrValidateRemoteHttpsUrlWithOptions
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.UnknownHostException

/**
 * Guards requests whose URL was chosen by somebody else, so that a message cannot make this device
 * contact itself, its local network or a cloud metadata service.
 *
 * URL & IP SSRF validation delegates to `bitchat-core` (`nostrValidateRemoteHttpsUrl`, formally
 * verified in Kani for IPv4/IPv6 private/reserved/mapped range blocking).
 */
object PublicInternet {
    /** Parses [raw] if it is an HTTPS URL without credentials on a public host (or `.onion` when [allowOnion]). */
    fun httpsUrl(raw: String, allowOnion: Boolean = false): HttpUrl? {
        val validated = nostrValidateRemoteHttpsUrlWithOptions(raw, allowOnion) ?: return null
        return validated.toHttpUrlOrNull()
    }

    /**
     * Resolver for direct connections that also rejects public names pointing at private addresses.
     * Behind Tor the exit node resolves names, so this is never consulted there.
     */
    val dns: Dns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> =
            Dns.SYSTEM.lookup(hostname).filter(::isPublicAddress).ifEmpty {
                throw UnknownHostException("No public address")
            }
    }

    internal fun isPublicAddress(address: InetAddress): Boolean {
        val rawHost = address.hostAddress?.substringBefore('%') ?: return false
        val probeUrl = when (address) {
            is Inet4Address -> "https://$rawHost/"
            is Inet6Address -> "https://[$rawHost]/"
            else -> return false
        }
        return nostrValidateRemoteHttpsUrl(probeUrl) != null
    }
}
