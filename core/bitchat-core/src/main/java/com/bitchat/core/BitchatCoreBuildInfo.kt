package com.bitchat.core

import com.bitchat.android.core.rust.BuildConfig

/**
 * Build provenance of the vendored Rust `bitchat-core` native library, sourced directly from
 * `core/bitchat-core/PROVENANCE.json` at Gradle configuration time.
 */
object BitchatCoreBuildInfo {
    val version: String = BuildConfig.BITCHAT_CORE_VERSION
    val commitHash: String = BuildConfig.BITCHAT_CORE_COMMIT
    val shortCommitHash: String = BuildConfig.BITCHAT_CORE_SHORT_COMMIT
}
