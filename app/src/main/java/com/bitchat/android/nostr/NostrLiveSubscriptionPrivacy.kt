package com.bitchat.android.nostr

import com.bitchat.core.LiveSubscriptionRevocationPlanFfi
import com.bitchat.core.privacyPlanLiveSubscriptionRevocation

internal object NostrLiveSubscriptionPrivacy {
    fun closeTargets(
        liveSubscriptionIds: Set<String>,
        subscriptionsByRelay: Map<String, Set<String>>,
    ): Map<String, Set<String>> = buildMap {
        subscriptionsByRelay.forEach { (relayUrl, relaySubscriptionIds) ->
            val matchingIds = relaySubscriptionIds.intersect(liveSubscriptionIds)
            if (matchingIds.isNotEmpty()) put(relayUrl, matchingIds)
        }
    }

    /**
     * Partition relays holding live subscriptions into shared relays (emit `CLOSE` only) vs.
     * live-only relays (disconnect socket immediately) via `bitchat-core`.
     */
    fun planRevocation(
        relaysForLiveSubs: Collection<String>,
        relaysUsedByNonLiveSubs: Collection<String>,
    ): LiveSubscriptionRevocationPlanFfi = privacyPlanLiveSubscriptionRevocation(
        relaysForLiveSubs = relaysForLiveSubs.toList(),
        relaysUsedByNonLiveSubs = relaysUsedByNonLiveSubs.toList(),
    )
}
