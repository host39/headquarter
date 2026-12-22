// The agent's Android shell (ADR-013, ADR-015): platform APIs only (no AndroidX, no Google
// services). The Rust library comes from `scripts/agent-android.sh`, which leaves one
// `libheadquarter.so` per ABI in `build/jniLibs`.
plugins {
    id("com.android.application")
}

android {
    namespace = "com.host39.headquarter"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.host39.headquarter"
        minSdk = 31
        targetSdk = 36
        versionCode = 1
        versionName = "0.0.0"
    }

    sourceSets.named("main") {
        jniLibs.directories += "build/jniLibs"
    }

    // One APK per ABI, so a phone downloads one library.
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86_64")
            isUniversalApk = false
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            // Android installs only signed APKs. App signing is out of scope (DotMCP app
            // distribution), so release builds carry the build machine's throwaway debug key: an
            // APK from another build cannot update this one (see apps/agent-android/README.md).
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    packaging {
        // Stored uncompressed and 16 KB aligned, so the library maps in place on 16 KB pages.
        jniLibs.useLegacyPackaging = false
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
        // The failure itself names only the first finding.
        textReport = true
        textOutput = file("stdout")
        // It targets the newest API level the pinned plugin knows.
        disable += setOf("OldTargetApi", "GradleDependency", "AndroidGradlePluginVersion")
    }
}
