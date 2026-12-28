package com.bitchat.android.board

import com.bitchat.android.util.dataFromHexString
import com.bitchat.android.util.hexEncodedString
import com.bitchat.core.WireException
import com.bitchat.core.boardWireOpJson
import com.bitchat.core.cryptoEd25519Verify
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.math.BigInteger

/**
 * Payload of a `BOARD_POST` (`0x23`) packet: a signed notice, or the signed deletion of one.
 *
 * Wire encoding/decoding and canonical signing preimages are delegated to shared Rust
 * `bitchat-core` (`board_wire_op_json`), matching iOS `BoardPackets.swift` byte-for-byte.
 *
 * The author signs the payload itself, so anyone can check a notice after its author has left.
 */
sealed class BoardWire(
    val postID: ByteArray,
    val authorSigningKey: ByteArray,
    val signature: ByteArray
) {
    /** The bytes the author signs. Fields of variable length carry their length. */
    abstract fun signingBytes(): ByteArray

    abstract fun encode(): ByteArray

    fun hasValidSignature(): Boolean = try {
        cryptoEd25519Verify(authorSigningKey, signingBytes(), signature)
    } catch (_: RuntimeException) {
        false
    }

    fun isBy(signingKey: ByteArray): Boolean = authorSigningKey.contentEquals(signingKey)

    // The signature covers every field.
    override fun equals(other: Any?): Boolean =
        other is BoardWire && other.javaClass == javaClass &&
            signature.contentEquals(other.signature) &&
            authorSigningKey.contentEquals(other.authorSigningKey) &&
            signingBytes().contentEquals(other.signingBytes())

    override fun hashCode(): Int = signature.contentHashCode()

    companion object {
        const val POST_ID_LENGTH = 16
        const val MAX_CONTENT_BYTES = 512
        const val MAX_NICKNAME_BYTES = 64
        const val MAX_LIFETIME_MS: Long = 7 * 24 * 60 * 60 * 1000L
        internal const val SIGNING_KEY_LENGTH = 32
        internal const val SIGNATURE_LENGTH = 64
        internal const val MAX_GEOHASH_LENGTH = 12

        /** Checks the format only. Call [hasValidSignature] before trusting the result. */
        fun decode(payload: ByteArray): BoardWire? {
            val req = JsonObject().apply {
                addProperty("wire_hex", payload.hexEncodedString())
            }
            val decodedJson = try {
                boardWireOpJson("decode", req.toString())
            } catch (_: WireException) {
                return null
            }
            return parseBoardWireJson(JsonParser.parseString(decodedJson).asJsonObject)
        }

        internal fun parseBoardPostJson(obj: JsonObject): BoardPost? {
            val postID = obj.get("post_id_hex")?.asString?.dataFromHexString() ?: return null
            val authorKey = obj.get("author_signing_key_hex")?.asString?.dataFromHexString() ?: return null
            val signature = obj.get("signature_hex")?.asString?.dataFromHexString() ?: return null
            return BoardPost(
                postID = postID,
                geohash = obj.get("geohash").asString,
                content = obj.get("content").asString,
                authorSigningKey = authorKey,
                authorNickname = obj.get("author_nickname").asString,
                createdAtMs = obj.get("created_at_ms").asBigInteger.toLong().toULong(),
                expiresAtMs = obj.get("expires_at_ms").asBigInteger.toLong().toULong(),
                flags = obj.get("flags").asInt.toByte(),
                signature = signature
            )
        }

        internal fun parseBoardWireJson(obj: JsonObject): BoardWire? = when (obj.get("kind")?.asString) {
            "post" -> parseBoardPostJson(obj)
            "tombstone" -> {
                val postID = obj.get("post_id_hex")?.asString?.dataFromHexString() ?: return null
                val authorKey = obj.get("author_signing_key_hex")?.asString?.dataFromHexString() ?: return null
                val signature = obj.get("signature_hex")?.asString?.dataFromHexString() ?: return null
                BoardTombstone(
                    postID = postID,
                    authorSigningKey = authorKey,
                    deletedAtMs = obj.get("deleted_at_ms").asBigInteger.toLong().toULong(),
                    signature = signature
                )
            }
            else -> null
        }
    }
}

/** A notice. [geohash] is empty for the mesh board, the only board Android shows. */
class BoardPost(
    postID: ByteArray,
    val geohash: String,
    val content: String,
    authorSigningKey: ByteArray,
    val authorNickname: String,
    val createdAtMs: ULong,
    val expiresAtMs: ULong,
    val flags: Byte,
    signature: ByteArray
) : BoardWire(postID, authorSigningKey, signature) {
    val isUrgent: Boolean get() = flags.toInt() and FLAG_URGENT != 0
    val isOnMeshBoard: Boolean get() = geohash.isEmpty()

    override fun signingBytes(): ByteArray = signingBytes(
        postID, geohash, content, authorSigningKey, authorNickname, createdAtMs, expiresAtMs, flags
    )

    override fun encode(): ByteArray {
        val req = JsonObject().apply {
            addProperty("post_id_hex", postID.hexEncodedString())
            addProperty("geohash", geohash)
            addProperty("content", content)
            addProperty("author_signing_key_hex", authorSigningKey.hexEncodedString())
            addProperty("author_nickname", authorNickname)
            addProperty("created_at_ms", BigInteger(createdAtMs.toString()))
            addProperty("expires_at_ms", BigInteger(expiresAtMs.toString()))
            addProperty("flags", flags.toInt() and 0xFF)
            addProperty("signature_hex", signature.hexEncodedString())
            addProperty("validate", false)
        }
        val res = JsonParser.parseString(boardWireOpJson("encode_post", req.toString())).asJsonObject
        return requireNotNull(res.get("wire_hex").asString.dataFromHexString())
    }

    companion object {
        const val FLAG_URGENT = 0x01

        fun signingBytes(
            postID: ByteArray,
            geohash: String,
            content: String,
            authorSigningKey: ByteArray,
            authorNickname: String,
            createdAtMs: ULong,
            expiresAtMs: ULong,
            flags: Byte
        ): ByteArray {
            val req = JsonObject().apply {
                addProperty("post_id_hex", postID.hexEncodedString())
                addProperty("geohash", geohash)
                addProperty("content", content)
                addProperty("author_signing_key_hex", authorSigningKey.hexEncodedString())
                addProperty("author_nickname", authorNickname)
                addProperty("created_at_ms", BigInteger(createdAtMs.toString()))
                addProperty("expires_at_ms", BigInteger(expiresAtMs.toString()))
                addProperty("flags", flags.toInt() and 0xFF)
            }
            val res = JsonParser.parseString(boardWireOpJson("post_signing_bytes", req.toString())).asJsonObject
            return requireNotNull(res.get("signing_bytes_hex").asString.dataFromHexString())
        }
    }
}

/** The deletion of a notice. Counts only if the notice has the same [authorSigningKey]. */
class BoardTombstone(
    postID: ByteArray,
    authorSigningKey: ByteArray,
    val deletedAtMs: ULong,
    signature: ByteArray
) : BoardWire(postID, authorSigningKey, signature) {

    override fun signingBytes(): ByteArray = signingBytes(postID, deletedAtMs)

    override fun encode(): ByteArray {
        val req = JsonObject().apply {
            addProperty("post_id_hex", postID.hexEncodedString())
            addProperty("author_signing_key_hex", authorSigningKey.hexEncodedString())
            addProperty("deleted_at_ms", BigInteger(deletedAtMs.toString()))
            addProperty("signature_hex", signature.hexEncodedString())
        }
        val res = JsonParser.parseString(boardWireOpJson("encode_tombstone", req.toString())).asJsonObject
        return requireNotNull(res.get("wire_hex").asString.dataFromHexString())
    }

    companion object {
        fun signingBytes(postID: ByteArray, deletedAtMs: ULong): ByteArray {
            val req = JsonObject().apply {
                addProperty("post_id_hex", postID.hexEncodedString())
                addProperty("deleted_at_ms", BigInteger(deletedAtMs.toString()))
            }
            val res = JsonParser.parseString(boardWireOpJson("tombstone_signing_bytes", req.toString())).asJsonObject
            return requireNotNull(res.get("signing_bytes_hex").asString.dataFromHexString())
        }
    }
}
