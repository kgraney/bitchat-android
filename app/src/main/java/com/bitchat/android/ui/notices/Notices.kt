package com.bitchat.android.ui.notices

import com.bitchat.android.board.BoardPost
import com.bitchat.android.board.BoardStore
import com.bitchat.android.util.toHexString
import com.bitchat.core.BoardNoticeCandidateFfi
import com.bitchat.core.boardNoticeId
import com.bitchat.core.boardNoticeSummary
import com.bitchat.core.boardOrganizeMeshNotices
import com.bitchat.core.boardPostIsLiveOnMeshBoard

/** A notice from the mesh board, ready to be shown. */
data class Notice(
    val post: BoardPost,
    val isOwn: Boolean,
    /** From someone else, and the notices page has not been open since it arrived. */
    val isNew: Boolean,
    /** Fingerprint of whoever wrote it. Null for a stranger, who can only be hidden, not blocked. */
    val authorFingerprint: String?
) {
    val id: String = noticeID(post)

    /** On one line, for where there is no room for more. */
    val summary: String get() = boardNoticeSummary(post.content)

    val createdAtSeconds: Long get() = post.createdAtMs.toLong() / 1000
    val expiresAtSeconds: Long get() = post.expiresAtMs.toLong() / 1000
}

/** The notices to show: urgent ones first, then the newest. */
data class NoticesState(val notices: List<Notice> = emptyList()) {
    val new: List<Notice> = notices.filter { it.isNew }

    /** How many are from other people. */
    val othersCount: Int = notices.count { !it.isOwn }

    /** We have as many as one person can have, so posting another removes our oldest. */
    val isOwnLimitReached: Boolean = notices.count { it.isOwn } >= BoardStore.MAX_POSTS_PER_AUTHOR
}

/** Includes the author: post IDs are not secret, and anyone else could use the same one. */
internal fun noticeID(post: BoardPost): String =
    boardNoticeId(post.postID, post.authorSigningKey)

/** What is on the mesh board at [nowMs] for this person. Leaves out what they hid or blocked. */
internal fun organizeNotices(
    posts: List<BoardPost>,
    nowMs: Long,
    memory: NoticeMemory.Contents,
    isOwn: (BoardPost) -> Boolean,
    fingerprintOf: (BoardPost) -> String?,
    isBlocked: (fingerprint: String) -> Boolean
): NoticesState {
    val candidates = posts.mapIndexed { index, post ->
        val own = isOwn(post)
        val fp = if (own) null else fingerprintOf(post)
        BoardNoticeCandidateFfi(
            index = index.toUInt(),
            postIdHex = post.postID.toHexString(),
            authorSigningKeyHex = post.authorSigningKey.toHexString(),
            isOnMeshBoard = post.isOnMeshBoard,
            isUrgent = post.isUrgent,
            createdAtMs = post.createdAtMs,
            expiresAtMs = post.expiresAtMs,
            isOwn = own,
            authorFingerprint = fp,
            isBlocked = fp != null && isBlocked(fp)
        )
    }
    val organized = boardOrganizeMeshNotices(
        candidates = candidates,
        nowMs = nowMs.coerceAtLeast(0L).toULong(),
        seenIds = memory.seen.keys.toList(),
        hiddenIds = memory.hidden.keys.toList()
    )
    return NoticesState(
        organized.notices.map { item ->
            Notice(
                post = posts[item.index.toInt()],
                isOwn = item.isOwn,
                isNew = item.isNew,
                authorFingerprint = item.authorFingerprint
            )
        }
    )
}

internal fun BoardPost.isLiveOnMeshBoard(nowMs: Long): Boolean =
    boardPostIsLiveOnMeshBoard(geohash, expiresAtMs, nowMs.coerceAtLeast(0L).toULong())
