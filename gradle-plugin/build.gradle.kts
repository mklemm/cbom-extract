import org.gradle.plugin.compatibility.compatibility

plugins {
    id("buildsrc.convention.kotlin-library")
    id("com.gradle.plugin-publish") version "2.2.1"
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
    website.set("https://github.com/mklemm/cbom-extract")
    vcsUrl.set("https://github.com/mklemm/cbom-extract.git")
    plugins {
        create("cbom") {
            id = "net.codesup.cbom"
            implementationClass = "net.codesup.cbom.gradle.CbomGradlePlugin"
            displayName = "CBOM Extract"
            description = "Generate a JVM cryptographic bill of materials, or upload an existing CBOM explicitly"
            tags.set(listOf("cbom", "cyclonedx", "cryptography", "software-supply-chain"))
            compatibility {
                features {
                    configurationCache = true
                }
            }
        }
    }
}
