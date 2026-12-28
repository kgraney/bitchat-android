package com.bitchat.android.nostr

import com.bitchat.core.BoundedIdSet as CoreBoundedIdSet
import com.bitchat.core.VerifiedEventFilter as CoreVerifiedEventFilter

/**
 * Fail-closed admission for observe-only traffic, backed by shared Rust `bitchat-core`.
 *
 * Every distinct event is signature-verified once (which also re-hashes its id). A repeat of an
 * admitted id is dropped without reading its fields, so a relay cannot replay a known id with a
 * new pubkey or timestamp. Failed ids are not remembered: an attacker who sends a forged copy
 * first must not be able to block the genuine event.
 */
internal class VerifiedEventFilter(
    capacity: Int = DEFAULT_CAPACITY,
    private val verify: ((NostrEvent) -> Boolean)? = null
) {
    private val cap = capacity.coerceAtLeast(1).toUInt()
    private val coreFilter: CoreVerifiedEventFilter? =
        if (verify == null) CoreVerifiedEventFilter(cap) else null
    private val customAdmitted: CoreBoundedIdSet? =
        if (verify != null) CoreBoundedIdSet(cap) else null

    fun admit(event: NostrEvent): Boolean {
        val verifier = verify
        if (verifier == null) {
            if (event.kind < 0 || event.sig == null || event.id.isEmpty() || event.pubkey.isEmpty()) {
                return false
            }
            return coreFilter!!.admit(event.toCoreEvent())
        }
        val admitted = customAdmitted!!
        if (admitted.contains(event.id)) return false
        if (!verifier(event)) return false
        admitted.add(event.id)
        return true
    }

    private companion object {
        const val DEFAULT_CAPACITY = 20_000
    }
}
