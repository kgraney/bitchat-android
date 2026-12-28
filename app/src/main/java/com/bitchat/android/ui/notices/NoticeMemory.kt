package com.bitchat.android.ui.notices

import com.bitchat.android.identity.SecureIdentityStateManager
import com.bitchat.core.BoardAuthorBindingFfi
import com.bitchat.core.BoardNoticeExpiryFfi
import com.bitchat.core.BoardNoticeMemoryContentsFfi
import com.bitchat.core.BoardNoticeMemoryUpdateFfi
import com.bitchat.core.boardNoticeMemoryDecodeJson
import com.bitchat.core.boardNoticeMemoryHide
import com.bitchat.core.boardNoticeMemoryMarkSeen
import com.bitchat.core.boardNoticeMemoryRememberAuthors
import dagger.hilt.android.scopes.ActivityRetainedScoped
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import javax.inject.Inject

/**
 * What this phone remembers about notices: which were seen or hidden, and who wrote them. Kept in
 * the encrypted store and erased with it by a panic wipe. Writes to disk, so not for the main thread.
 *
 * JSON coding, expiry pruning, author LRU capping, and no-op detection are delegated to `bitchat-core`.
 */
@ActivityRetainedScoped
class NoticeMemory internal constructor(
    private val load: () -> String?,
    private val save: (String) -> Unit,
    private val clockMs: () -> Long
) {
    @Inject
    constructor(identity: SecureIdentityStateManager) : this(
        load = { identity.getSecureValue(KEY) },
        save = { identity.storeSecureValue(KEY, it) },
        clockMs = System::currentTimeMillis
    )

    data class Contents(
        /** Notice ID to when the notice expires, and can be forgotten. */
        val seen: Map<String, Long> = emptyMap(),
        val hidden: Map<String, Long> = emptyMap(),
        /** Signing key to fingerprint. Still tells who wrote a notice once they are out of range. */
        val authors: Map<String, String> = emptyMap()
    )

    private val _contents by lazy { MutableStateFlow(read()) }
    val contents: StateFlow<Contents> get() = _contents.asStateFlow()

    @Synchronized
    fun markSeen(notices: Collection<Notice>) {
        val entries = notices.map {
            BoardNoticeExpiryFfi(id = it.id, expiresAtMs = it.post.expiresAtMs.toLong())
        }
        applyUpdate(boardNoticeMemoryMarkSeen(_contents.value.toCore(), entries, clockMs()))
    }

    @Synchronized
    fun hide(notice: Notice) {
        val entry = BoardNoticeExpiryFfi(
            id = notice.id,
            expiresAtMs = notice.post.expiresAtMs.toLong()
        )
        applyUpdate(boardNoticeMemoryHide(_contents.value.toCore(), entry, clockMs()))
    }

    @Synchronized
    fun rememberAuthors(found: Map<String, String>) {
        val bindings = found.map { (key, fp) ->
            BoardAuthorBindingFfi(signingKeyHex = key, fingerprint = fp)
        }
        applyUpdate(boardNoticeMemoryRememberAuthors(_contents.value.toCore(), bindings, clockMs()))
    }

    private fun applyUpdate(update: BoardNoticeMemoryUpdateFfi) {
        if (!update.changed) return
        update.encodedJson?.let(save)
        _contents.value = update.contents.toAndroid()
    }

    private fun read(): Contents =
        load()?.let { boardNoticeMemoryDecodeJson(it).toAndroid() } ?: Contents()

    private companion object {
        const val KEY = "mesh_notices_v1"

        fun Contents.toCore(): BoardNoticeMemoryContentsFfi = BoardNoticeMemoryContentsFfi(
            seen = seen.map { (id, exp) -> BoardNoticeExpiryFfi(id = id, expiresAtMs = exp) },
            hidden = hidden.map { (id, exp) -> BoardNoticeExpiryFfi(id = id, expiresAtMs = exp) },
            authors = authors.map { (k, fp) ->
                BoardAuthorBindingFfi(signingKeyHex = k, fingerprint = fp)
            }
        )

        fun BoardNoticeMemoryContentsFfi.toAndroid(): Contents = Contents(
            seen = seen.associateTo(LinkedHashMap(seen.size)) { it.id to it.expiresAtMs },
            hidden = hidden.associateTo(LinkedHashMap(hidden.size)) { it.id to it.expiresAtMs },
            authors = authors.associateTo(LinkedHashMap(authors.size)) {
                it.signingKeyHex to it.fingerprint
            }
        )
    }
}
