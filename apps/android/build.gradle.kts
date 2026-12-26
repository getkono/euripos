// The Android app of the device verification suite (docs/design/verify.md).
// `mise run verify:android` builds and runs it.

plugins {
    id("com.android.application") version "9.5.3"
}

val workspace = layout.projectDirectory.dir("../..")

// The component must be the version the crate was built for, which only
// Cargo.lock names.
val verifierVersion = providers.fileContents(workspace.file("Cargo.lock")).asText.map { lock ->
    Regex("""name = "rustls-platform-verifier-android"\nversion = "([^"]+)"""").find(lock)
        ?.groupValues?.get(1)
        ?: error("rustls-platform-verifier-android is not in Cargo.lock")
}

android {
    namespace = "org.getkono.euripos.verify"
    compileSdk = System.getenv("EURIPOS_ANDROID_PLATFORM").removePrefix("android-").toInt()
    buildToolsVersion = System.getenv("EURIPOS_ANDROID_BUILD_TOOLS")

    defaultConfig {
        minSdk = System.getenv("EURIPOS_ANDROID_API").toInt()
        targetSdk = compileSdk
        versionCode = 1
        versionName = "1"
    }

    // libeuripos_verify.so per ABI, built by `cargo ndk`.
    sourceSets["main"].jniLibs.directories.add(providers.gradleProperty("jniLibs").get())

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Never published; any key installs it.
            signingConfig = signingConfigs.getByName("debug")
        }
        // Without ACCESS_NETWORK_STATE: see src/restricted/AndroidManifest.xml.
        create("restricted") {
            initWith(getByName("debug"))
            applicationIdSuffix = ".restricted"
        }
    }
}

dependencies {
    implementation(verifierVersion.map { "org.rustls:rustls-platform-verifier:$it" })
}
