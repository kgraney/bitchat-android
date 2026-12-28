plugins {
    id("bitchat.android.library")
    alias(libs.plugins.kotlin.parcelize)
}

android {
    namespace = "com.bitchat.android.core.mesh"

    defaultConfig {
        consumerProguardFiles("consumer-rules.pro")
    }

    testFixtures {
        enable = true
    }
}

// Shared mesh protocol, Noise/crypto, identity, gossip sync, conversation storage, and voice
// stack used by both :app and :wear. Replaces wear's syncSharedAppSources copy task.
dependencies {
    api(project(":core:domain"))
    api(project(":core:bitchat-core"))
    api(libs.kotlinx.coroutines.android)
    api(libs.javax.inject)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.process)
    implementation(libs.gson)
    implementation(libs.androidx.security.crypto)
    constraints {
        implementation(libs.google.tink.android) {
            because("Keep androidx.security:security-crypto's transitive Tink upgraded to 1.23.0")
        }
    }

    testImplementation(libs.jna)
    testImplementation(libs.bundles.testing)
}
