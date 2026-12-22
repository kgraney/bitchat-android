plugins {
    id("bitchat.android.library")
}

android {
    namespace = "com.bitchat.android.core.rust"

    defaultConfig {
        consumerProguardFiles("consumer-rules.pro")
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
