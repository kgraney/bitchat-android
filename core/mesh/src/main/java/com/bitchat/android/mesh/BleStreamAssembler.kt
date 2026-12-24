package com.bitchat.android.mesh

import com.bitchat.android.util.dataFromHexString
import com.bitchat.android.util.toHexString
import com.bitchat.core.BleTransportPolicyEngine
import com.google.gson.JsonObject
import com.google.gson.JsonParser

/**
 * Per-link BLE GATT notification/write stream framer backed by shared Rust `bitchat-core`
 * (`NotificationStreamAssembler` via `BleTransportPolicyEngine`).
 *
 * Reassembles frames split across multiple GATT notifications/writes, splits coalesced frames,
 * discards leading PKCS#7 padding bytes, resets stalled partial frames after 250 ms, and enforces
 * the 8 MiB hard buffer ceiling.
 */
internal class BleStreamAssembler : AutoCloseable {
    private val engine = BleTransportPolicyEngine()

    @Synchronized
    fun appendChunk(chunk: ByteArray, nowMs: Long = System.currentTimeMillis()): List<ByteArray> {
        if (chunk.isEmpty()) return emptyList()
        return try {
            val req = JsonObject().apply {
                addProperty("chunk_hex", chunk.toHexString())
                addProperty("now_ms", nowMs.coerceAtLeast(0L))
            }
            val resp = JsonParser.parseString(
                engine.commandJson("stream_append_chunk", req.toString())
            ).asJsonObject
            val arr = resp.getAsJsonArray("frames_hex") ?: return emptyList()
            arr.mapNotNull { el ->
                val hex = el.asString
                if (hex.isNullOrEmpty()) null else hex.dataFromHexString()
            }
        } catch (_: Exception) {
            // Fallback to single-frame passthrough if FFI JSON call fails unexpectedly.
            listOf(chunk)
        }
    }

    @Synchronized
    fun reset() {
        runCatching { engine.commandJson("stream_reset", "{}") }
    }

    @Synchronized
    override fun close() {
        runCatching { engine.close() }
    }
}
