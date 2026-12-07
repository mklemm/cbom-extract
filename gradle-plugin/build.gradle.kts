plugins {
    id("buildsrc.convention.kotlin-library")
    `java-gradle-plugin`
    `maven-publish`
}

description = "Gradle integration for generating and explicitly uploading CBOMs"

dependencies {
    implementation(project(":build-integration"))
    implementation(project(":cyclonedx-export"))
    implementation(project(":cbomkit-client"))
    testImplementation(gradleTestKit())
    testImplementation(testFixtures(project(":build-integration")))
    testImplementation(libs.cyclonedx.core)
    testRuntimeOnly(libs.junit.platform.launcher)
}

gradlePlugin {
    plugins {
        create("cbom") {
            id = "net.codesup.cbom"
            implementationClass = "net.codesup.cbom.gradle.CbomGradlePlugin"
            displayName = "CBOM Extract"
            description = "Generate a JVM cryptographic bill of materials, or upload an existing CBOM explicitly"
        }
    }
}
