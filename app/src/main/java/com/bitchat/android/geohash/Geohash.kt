package com.bitchat.android.geohash

import com.bitchat.core.geohashDecodeBounds
import com.bitchat.core.geohashDecodeCenter
import com.bitchat.core.geohashEncode
import com.bitchat.core.geohashNeighbors

/**
 * Lightweight Geohash encoder used for Location Channels backed by shared Rust `bitchat-core`.
 * Encodes latitude/longitude to base32 geohash with a fixed precision.
 */
object Geohash {

    const val MAX_LENGTH = 12
    private val base32Chars = "0123456789bcdefghjkmnpqrstuvwxyz".toCharArray()
    private val charToValue: Map<Char, Int> = base32Chars.withIndex().associate { it.value to it.index }

    /** True when [ch] is a lowercase base32 geohash character. */
    fun isValidChar(ch: Char): Boolean = charToValue.containsKey(ch)

    /** True when [value] is 1..[maxLength] lowercase base32 geohash characters. */
    fun isValidLowercase(value: String, maxLength: Int = MAX_LENGTH): Boolean =
        value.length in 1..maxLength && value.all(::isValidChar)

    /** Trims, lowercases, and validates length 1..[maxLength] against the base32 geohash alphabet. */
    fun canonicalize(raw: String?, maxLength: Int = MAX_LENGTH): String? {
        val candidate = raw?.trim()?.lowercase() ?: return null
        return candidate.takeIf { isValidLowercase(it, maxLength) }
    }

    data class Bounds(val latMin: Double, val latMax: Double, val lonMin: Double, val lonMax: Double)

    /**
     * Encodes the provided coordinates into a geohash string via `bitchat-core`.
     */
    fun encode(latitude: Double, longitude: Double, precision: Int): String {
        if (precision <= 0) return ""
        return geohashEncode(latitude, longitude, precision.toUInt())
    }

    /**
     * True when every character of [geohash] is a base32 geohash digit and the
     * string is non-empty, i.e. when it names an actual cell.
     */
    fun isValid(geohash: String): Boolean =
        geohash.isNotEmpty() && geohash.lowercase().all { charToValue.containsKey(it) }

    /**
     * Decodes a geohash string to the center latitude/longitude of its cell.
     * @return Pair(latitude, longitude)
     */
    fun decodeToCenter(geohash: String): Pair<Double, Double> {
        if (!isValid(geohash)) return 0.0 to 0.0
        val center = geohashDecodeCenter(geohash)
        return center.lat to center.lon
    }

    /**
     * Decodes a geohash string to the center latitude/longitude of its cell, or
     * null when the string does not name a cell.
     */
    fun decodeToCenterOrNull(geohash: String): Pair<Double, Double>? =
        if (isValid(geohash)) decodeToCenter(geohash) else null

    /**
     * Decodes a geohash string to a bounding box, or null when the string does
     * not name a cell. See [decodeToCenterOrNull].
     */
    fun decodeToBoundsOrNull(geohash: String): Bounds? =
        if (isValid(geohash)) decodeToBounds(geohash) else null

    /**
     * Decodes a geohash string to bounding box (lat/lon min/max).
     *
     * An empty or malformed geohash yields the degenerate box at (0, 0).
     */
    fun decodeToBounds(geohash: String): Bounds {
        if (!isValid(geohash)) return Bounds(0.0, 0.0, 0.0, 0.0)
        val b = geohashDecodeBounds(geohash)
        return Bounds(
            latMin = b.latMin,
            latMax = b.latMax,
            lonMin = b.lonMin,
            lonMax = b.lonMax
        )
    }

    /**
     * Returns the neighboring geohash cells at the same precision as the input via `bitchat-core`.
     */
    fun neighborsSamePrecision(geohash: String): Set<String> {
        if (!isValid(geohash)) return emptySet()
        if (geohash.length <= MAX_LENGTH) {
            return geohashNeighbors(geohash).toSet()
        }
        val p = geohash.length
        val b = decodeToBounds(geohash)
        val dLat = b.latMax - b.latMin
        val dLon = b.lonMax - b.lonMin
        val neighbors = mutableSetOf<String>()
        for (dy in -1..1) {
            for (dx in -1..1) {
                if (dx == 0 && dy == 0) continue
                val centerLat = (b.latMin + b.latMax) / 2 + dy * dLat
                var centerLon = (b.lonMin + b.lonMax) / 2 + dx * dLon
                while (centerLon > 180.0) centerLon -= 360.0
                while (centerLon < -180.0) centerLon += 360.0
                val enc = encode(centerLat.coerceIn(-90.0, 90.0), centerLon, p)
                if (enc.isNotEmpty() && enc != geohash) neighbors.add(enc)
            }
        }
        return neighbors
    }
}
