plugins {
    id("buildsrc.convention.kotlin-library")
}

description = "Representative compiled application and dependency fixtures for scanner tests"

// Analyze real older class files even while the scanner runs on JDK 25.
java {
    sourceCompatibility = JavaVersion.VERSION_1_8
    targetCompatibility = JavaVersion.VERSION_1_8
}
kotlin {
    compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_1_8)
    compilerOptions.javaParameters.set(true)
}
tasks.withType<JavaCompile>().configureEach {
    options.release.set(8)
    options.compilerArgs.add("-parameters")
    options.isDebug = true
    options.debugOptions.debugLevel = "source,lines,vars"
}

dependencies {
    implementation(libs.bouncycastle.provider)
}

// Package the additional public API separately from its callers, just like a binary dependency.
tasks.jar {
    exclude("net/codesup/cbom/fixture/extension/**")
}

val extensionJar = tasks.register<Jar>("extensionJar") {
    archiveClassifier.set("extension")
    from(sourceSets.main.get().output)
    include("net/codesup/cbom/fixture/extension/**")
}

configurations.create("extensionJar") {
    isCanBeConsumed = true
    isCanBeResolved = false
    outgoing.artifact(extensionJar)
}
