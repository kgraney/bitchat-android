package com.bitchat.android.ui.notices

import com.bitchat.android.board.BoardPost
import com.bitchat.android.mesh.MeshService
import com.bitchat.android.services.ContactIdentityResolver
import com.bitchat.android.util.toHexString
import com.bitchat.core.BoardAuthorBindingFfi
import com.bitchat.core.boardResolveNoticeAuthors

/**
 * Finds out who wrote a notice. A notice carries only its author's signing key, but people are known,
 * and blocked, by the fingerprint of their Noise key. Someone's announcement links the two while they
 * are in range; [NoticeMemory] keeps that link for when they are gone.
 *
 * Resolution and session-proven key precedence are delegated to `bitchat-core`.
 */
internal class NoticeAuthors(
    private val mesh: () -> MeshService,
    /** The signing key someone proved to have over an encrypted session, if there was one. */
    private val provenSigningKey: (fingerprint: String) -> ByteArray?,
    private val memory: NoticeMemory
) {
    /** Fingerprints by signing key, in hex, for each author of [posts] who is known. */
    fun find(posts: List<BoardPost>, blocked: Set<String>): Map<String, String> {
        val wantedKeys = posts.map { it.authorSigningKey.toHexString() }
        val remembered = memory.contents.value.authors.map { (key, fp) ->
            BoardAuthorBindingFfi(signingKeyHex = key, fingerprint = fp)
        }
        val meshService = mesh()
        val verifiedPeers = buildList {
            meshService.getPeerNicknames().keys.forEach { peerID ->
                val peer = meshService.getPeerInfo(peerID)
                    ?.takeIf { it.hasVerifiedAnnouncement } ?: return@forEach
                val noiseKey = peer.noisePublicKey ?: return@forEach
                val signingKey = peer.signingPublicKey ?: return@forEach
                add(
                    BoardAuthorBindingFfi(
                        signingKeyHex = signingKey.toHexString(),
                        fingerprint = ContactIdentityResolver.fingerprintHex(noiseKey)
                    )
                )
            }
        }
        val fingerprintsToCheck = linkedSetOf<String>().apply {
            remembered.forEach { add(it.fingerprint) }
            verifiedPeers.forEach { add(it.fingerprint) }
            addAll(blocked)
        }
        val proven = fingerprintsToCheck.mapNotNull { fp ->
            provenSigningKey(fp)?.let { key ->
                BoardAuthorBindingFfi(signingKeyHex = key.toHexString(), fingerprint = fp)
            }
        }
        val resolved = boardResolveNoticeAuthors(
            wantedSigningKeys = wantedKeys,
            rememberedAuthors = remembered,
            verifiedMeshPeers = verifiedPeers,
            provenBindings = proven,
            blockedFingerprints = blocked.toList()
        )
        val found = LinkedHashMap<String, String>(resolved.size)
        resolved.forEach { found[it.signingKeyHex] = it.fingerprint }
        memory.rememberAuthors(found)
        return found
    }
}
