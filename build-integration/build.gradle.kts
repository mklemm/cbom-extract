plugins {
    id("buildsrc.convention.kotlin-library")
    `java-test-fixtures`
}

description = "Shared build adapter workflow for resolved classpaths, provenance and local generation"

dependencies {
    api(project(":classpath-scanner"))
    implementation(project(":cyclonedx-export"))
    implementation(libs.cyclonedx.core)
    testRuntimeOnly(libs.junit.platform.launcher)
    testFixturesApi(libs.cyclonedx.core)
    testFixturesImplementation(kotlin("test"))
}

// TestKit/CLI fixture utilities are internal to this build, not published library features.
(components["java"] as AdhocComponentWithVariants).withVariantsFromConfiguration(configurations["testFixturesApiElements"]) { skip() }
(components["java"] as AdhocComponentWithVariants).withVariantsFromConfiguration(configurations["testFixturesRuntimeElements"]) { skip() }
