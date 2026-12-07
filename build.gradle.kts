// All modules have stable coordinates so both build adapters can be consumed from a Maven repository.
allprojects {
    group = "net.codesup.cbom"
    version = providers.gradleProperty("cbomVersion").getOrElse("0.1.0-SNAPSHOT").also {
        require(it.matches(Regex("[A-Za-z0-9._-]+"))) { "Invalid CBOM publication version" }
    }
}

val libraryModules = setOf("analysis-api", "analysis-cache", "bytecode-analysis", "crypto-model",
    "crypto-rules-api", "crypto-rules-jca", "crypto-rules-bouncycastle", "crypto-rules-jsse", "crypto-rules-tink",
    "crypto-rules-santuario", "crypto-rules-jose", "classpath-scanner",
    "cyclonedx-export", "cbomkit-client", "build-integration", "maven-plugin")

subprojects {
    if (name in libraryModules) {
        apply(plugin = "maven-publish")
        plugins.withId("java") {
            extensions.configure<PublishingExtension> {
                publications.create<MavenPublication>("mavenJava") {
                    from(components["java"])
                    if (project.name == "maven-plugin") {
                        artifactId = "cbom-extract-maven-plugin"
                        pom.packaging = "maven-plugin"
                    }
                    pom.name.set("CBOM Extract - ${project.name}")
                    pom.description.set("JVM bytecode cryptographic inventory")
                }
            }
        }
    }
    plugins.withId("maven-publish") {
        extensions.configure<PublishingExtension> {
            repositories.maven {
                name = "localBuild"
                url = uri(rootProject.layout.buildDirectory.dir("repository"))
            }
        }
    }
}
