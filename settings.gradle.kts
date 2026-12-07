// The settings file is the entry point of every Gradle build.
// Its primary purpose is to define the subprojects.
// It is also used for some aspects of project-wide configuration, like managing plugins, dependencies, etc.
// https://docs.gradle.org/current/userguide/settings_file_basics.html

dependencyResolutionManagement {
    // Use Maven Central as the default repository (where Gradle will download dependencies) in all subprojects.
    @Suppress("UnstableApiUsage")
    repositories {
        mavenCentral()
    }
}

plugins {
    // Use the Foojay Toolchains plugin to automatically download JDKs required by subprojects.
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}

// Include the scanner libraries and independent build-tool adapters.
// If there are changes in only one of the projects, Gradle will rebuild only the one that has changed.
// Learn more about structuring projects with Gradle - https://docs.gradle.org/8.7/userguide/multi_project_builds.html
include(
    ":analysis-api",
    ":bytecode-analysis",
    ":crypto-model",
    ":crypto-rules-api",
    ":crypto-rules-jca",
    ":crypto-rules-bouncycastle",
    ":crypto-rules-jsse",
    ":crypto-rules-tink",
    ":crypto-rules-santuario",
    ":crypto-rules-jose",
    ":classpath-scanner",
    ":analysis-cache",
    ":cyclonedx-export",
    ":cbomkit-client",
    ":build-integration",
    ":test-fixtures",
    ":gradle-plugin",
    ":maven-plugin",
)

rootProject.name = "cbom-extract"
