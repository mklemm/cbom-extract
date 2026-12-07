plugins {
    id("buildsrc.convention.kotlin-library")
    alias(libs.plugins.kotlinPluginSerialization)
}

description = "Bounded content-addressed persistence for approved analysis evidence"

dependencies {
    api(project(":analysis-api"))
    implementation(libs.kotlinxSerialization)
    testRuntimeOnly(libs.junit.platform.launcher)
}
