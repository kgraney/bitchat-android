package com.bitchat.android.board

import com.bitchat.android.mesh.MeshService
import com.bitchat.core.nicknameTruncateUtf8Bytes
import java.security.SecureRandom

/** Puts up and takes down this person's notices on the mesh board. */
class MeshNoticeBoard(
    private val mesh: () -> MeshService,
    private val clockMs: () -> Long = System::currentTimeMillis
) {
    fun isOwn(post: BoardPost): Boolean = mesh().getSigningPublicKey()?.let(post::isBy) == true

    /**
     * Signs a notice and hands it to the mesh. With nobody in range it waits in [BoardStore] and
     * spreads when someone comes by. Returns false if it cannot be sent, such as when it is empty
     * or longer than [BoardWire.MAX_CONTENT_BYTES].
     */
    fun post(content: String, nickname: String, lifetimeMs: Long, isUrgent: Boolean): Boolean {
        val trimmed = content.trim { it.isWhitespace() || it == BYTE_ORDER_MARK }
        if (trimmed.isEmpty() || trimmed.encodeToByteArray().size > BoardWire.MAX_CONTENT_BYTES) return false
        if (lifetimeMs !in 1..BoardWire.MAX_LIFETIME_MS) return false
        val mesh = mesh()
        val key = mesh.getSigningPublicKey() ?: return false
        val postID = ByteArray(BoardWire.POST_ID_LENGTH).also(SecureRandom()::nextBytes)
        val shownName = nicknameTruncateUtf8Bytes(
            nickname.trimStart(BYTE_ORDER_MARK),
            BoardWire.MAX_NICKNAME_BYTES.toUInt()
        )
        val createdAtMs = clockMs().toULong()
        val expiresAtMs = createdAtMs + lifetimeMs.toULong()
        val flags = (if (isUrgent) BoardPost.FLAG_URGENT else 0).toByte()
        val signature = mesh.signData(
            BoardPost.signingBytes(postID, MESH_BOARD, trimmed, key, shownName, createdAtMs, expiresAtMs, flags)
        ) ?: return false
        return mesh.sendBoardPayload(
            BoardPost(postID, MESH_BOARD, trimmed, key, shownName, createdAtMs, expiresAtMs, flags, signature)
                .encode()
        )
    }

    /** Deletes one of our own notices everywhere. Returns false for someone else's. */
    fun delete(post: BoardPost): Boolean {
        if (!isOwn(post)) return false
        val mesh = mesh()
        val deletedAtMs = clockMs().toULong()
        val signature = mesh.signData(BoardTombstone.signingBytes(post.postID, deletedAtMs)) ?: return false
        return mesh.sendBoardPayload(
            BoardTombstone(post.postID, post.authorSigningKey, deletedAtMs, signature).encode()
        )
    }

    private companion object {
        const val MESH_BOARD = ""

        /**
         * Invisible, and sometimes pasted along with text. iOS drops one at the start of a text when
         * reading it, after which the signature no longer matches.
         */
        const val BYTE_ORDER_MARK = '\uFEFF'
    }
}
