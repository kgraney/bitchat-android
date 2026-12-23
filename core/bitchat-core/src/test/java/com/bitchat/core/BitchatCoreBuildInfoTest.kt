package com.bitchat.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BitchatCoreBuildInfoTest {
    @Test
    fun `provenance commit hash and version match native bitchat-core library`() {
        assertTrue(
            "Expected 40-char hex git commit hash, got '${BitchatCoreBuildInfo.commitHash}'",
            Regex("^[0-9a-f]{40}$").matches(BitchatCoreBuildInfo.commitHash)
        )
        assertEquals(
            BitchatCoreBuildInfo.commitHash.substring(0, 7),
            BitchatCoreBuildInfo.shortCommitHash
        )
        assertEquals(coreVersion(), BitchatCoreBuildInfo.version)
    }
}
