import groovy.json.JsonSlurper

plugins {
    id("bitchat.android.library")
}

val provenanceFile = file("PROVENANCE.json")
@Suppress("UNCHECKED_CAST")
val provenance = JsonSlurper().parse(provenanceFile) as Map<String, Any?>
val coreGitCommit = (provenance["git_commit"] as? String).orEmpty().trim()
val coreShortCommit = if (coreGitCommit.length >= 7) coreGitCommit.substring(0, 7) else coreGitCommit
val coreVersion = (provenance["version"] as? String).orEmpty().trim()

android {
    namespace = "com.bitchat.android.core.rust"

    buildFeatures {
        buildConfig = true
    }

    defaultConfig {
        consumerProguardFiles("consumer-rules.pro")
        buildConfigField("String", "BITCHAT_CORE_COMMIT", "\"$coreGitCommit\"")
        buildConfigField("String", "BITCHAT_CORE_SHORT_COMMIT", "\"$coreShortCommit\"")
        buildConfigField("String", "BITCHAT_CORE_VERSION", "\"$coreVersion\"")
    }
}

// Vendored BitChat Rust protocol core (UniFFI + JNA).
// Leaf module: zero project dependencies. Native libbitchat_core.so files under
// src/main/jniLibs are built reproducibly via bitchat-core/scripts/rebuild-android-in-container.sh
// and verified against PROVENANCE.json and SHA256SUMS.
dependencies {
    implementation(libs.jna) {
        artifact {
            type = "aar"
        }
    }

    testImplementation(libs.jna)
    testImplementation(libs.bundles.testing)
}
