plugins {
    id("bitchat.android.library")
}

android {
    namespace = "com.bitchat.android.core.tor"
}

// Arti (Tor in Rust), its JNI bridge, OkHttpProvider, and PublicInternet SSRF guards.
// Depends only on :core:bitchat-core (leaf Rust protocol core). Native libarti_android.so files
// under src/main/jniLibs are verified by tools/arti-build/SHA256SUMS.
dependencies {
    implementation(project(":core:bitchat-core"))
    api(libs.okhttp)
    api(libs.kotlinx.coroutines.android)
    api(libs.javax.inject)

    testImplementation(libs.jna)
    testImplementation(libs.bundles.testing)
}
