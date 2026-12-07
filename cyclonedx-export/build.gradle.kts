plugins {
    id("buildsrc.convention.kotlin-library")
}

description = "CycloneDX CBOM serialization and schema validation"

dependencies {
    api(project(":crypto-model"))
    implementation(libs.cyclonedx.core)
    testRuntimeOnly(libs.junit.platform.launcher)
}
