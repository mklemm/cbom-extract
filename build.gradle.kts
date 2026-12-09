import org.gradle.api.publish.maven.tasks.PublishToMavenRepository

plugins {
    base
    id("org.jreleaser") version "1.20.0"
    id("org.jetbrains.dokka") version "2.2.0" apply false
}

val repositoryUrl = "https://github.com/mklemm/cbom-extract"
val publicationVersion = providers.gradleProperty("cbomVersion").getOrElse("1.0.0").also {
    require(it.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]*"))) { "Invalid CBOM publication version" }
}
val isRelease = !publicationVersion.endsWith("-SNAPSHOT", ignoreCase = true)
val centralStaging = layout.buildDirectory.dir("staging-deploy/$publicationVersion")
val licenseName = "The Apache License, Version 2.0"
val licenseUrl = "https://www.apache.org/licenses/LICENSE-2.0.txt"

// All modules have stable coordinates so both build adapters can be consumed from a Maven repository.
allprojects {
    group = "net.codesup.cbom"
    version = publicationVersion
}

val libraryModules = setOf("analysis-api", "analysis-cache", "bytecode-analysis", "crypto-model",
    "crypto-rules-api", "crypto-rules-jca", "crypto-rules-bouncycastle", "crypto-rules-jsse", "crypto-rules-tink",
    "crypto-rules-santuario", "crypto-rules-jose", "classpath-scanner",
    "cyclonedx-export", "cbomkit-client", "build-integration", "maven-plugin")

val prepareMavenCentralStaging = tasks.register<Delete>("prepareMavenCentralStaging") {
    delete(centralStaging)
}

val stageMavenCentral = tasks.register("stageMavenCentral") {
    group = "publishing"
    description = "Stage the Maven plugin and shared libraries for Maven Central"
    if (isRelease) dependsOn(libraryModules.map { ":$it:publishAllPublicationsToCentralStagingRepository" })
    doLast { require(isRelease) { "Maven Central releases require a non-SNAPSHOT -PcbomVersion" } }
}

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
        tasks.withType<Jar>().configureEach {
            if (name == "kotlinSourcesJar") {
                // Keep the Kotlin task from overwriting the published Gradle sources archive.
                destinationDirectory.set(layout.buildDirectory.dir("kotlin-sources"))
            }
            if (name in setOf("jar", "sourcesJar", "javadocJar", "publishedJavadocJar")) {
                from(rootProject.file("LICENSE")) { into("META-INF") }
            }
        }
        val publishToCentral = isRelease && project.name in libraryModules
        val documentation = if (publishToCentral) {
            apply(plugin = "org.jetbrains.dokka")
            plugins.withId("org.jetbrains.kotlin.jvm") {
                extensions.configure<JavaPluginExtension> { withSourcesJar() }
            }
            tasks.register<Jar>("publishedJavadocJar") {
                archiveClassifier.set("javadoc")
                from(tasks.named("dokkaGeneratePublicationHtml").map { it.outputs.files })
            }
        } else null
        extensions.configure<PublishingExtension> {
            repositories.maven {
                name = "localBuild"
                url = uri(rootProject.layout.buildDirectory.dir("repository"))
            }
            if (publishToCentral) repositories.maven {
                name = "centralStaging"
                url = uri(centralStaging)
            }
            publications.withType<MavenPublication>().configureEach {
                pom {
                    name.convention("CBOM Extract - ${project.name}")
                    description.convention("JVM bytecode cryptographic inventory")
                    url.set(repositoryUrl)
                    licenses { license {
                        name.set(licenseName)
                        url.set(licenseUrl)
                        distribution.set("repo")
                    } }
                    developers { developer {
                        id.set("mklemm")
                        name.set("Mirko Klemm")
                        url.set("https://github.com/mklemm")
                    } }
                    scm {
                        connection.set("scm:git:$repositoryUrl.git")
                        developerConnection.set("scm:git:ssh://git@github.com/mklemm/cbom-extract.git")
                        url.set(repositoryUrl)
                    }
                }
                if (documentation != null) artifact(documentation)
            }
        }
        tasks.withType<PublishToMavenRepository>().configureEach {
            if (name.endsWith("ToCentralStagingRepository")) dependsOn(prepareMavenCentralStaging)
        }
    }
}

jreleaser {
    project {
        name.set("cbom-extract")
        version.set(publicationVersion)
        description.set("JVM bytecode cryptographic inventory")
        authors.add("Mirko Klemm")
        license.set("Apache-2.0")
        links { homepage.set(repositoryUrl) }
    }
    release {
        generic {
            enabled.set(true)
            skipTag.set(true)
            skipRelease.set(true)
            token.set("unused")
        }
    }
    signing {
        setActive("ALWAYS")
        armored.set(true)
        setMode("FILE")
        val gnupg = File(providers.systemProperty("user.home").get(), ".gnupg")
        publicKey.set(gnupg.resolve("public.pgp").path)
        secretKey.set(gnupg.resolve("private.pgp").path)
    }
    deploy.maven.mavenCentral.create("sonatype") {
        setActive("RELEASE")
        url.set("https://central.sonatype.com/api/v1/publisher")
        stagingRepository(centralStaging.get().asFile.path)
    }
}

tasks.matching { it.name in setOf("jreleaserDeploy", "jreleaserFullRelease") }.configureEach {
    dependsOn(stageMavenCentral)
    doNotTrackState("Release operations must run against the newly staged artifact set")
}
