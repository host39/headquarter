// The Headquarter app for Android: the agent (ADR-013) and its screens (ADR-015).
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "headquarter-agent-android"
include(":app", ":agent", ":sample")
