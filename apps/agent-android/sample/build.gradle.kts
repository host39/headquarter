plugins {
    id("com.android.application")
}

android {
    namespace = "com.host39.headquarter.sample"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.host39.headquarter.sample"
        minSdk = 31
        targetSdk = 36
        versionCode = 1
        versionName = "0.0.0"
        ndk.abiFilters += "x86_64"
    }

    packaging {
        jniLibs.useLegacyPackaging = false
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
        disable += setOf("OldTargetApi", "GradleDependency", "AndroidGradlePluginVersion")
    }
}

dependencies {
    implementation(project(":agent"))
}
