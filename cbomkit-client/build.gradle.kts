plugins {
    id("buildsrc.convention.kotlin-library")
}

description = "Separate Mnemosyne upload adapter for serialized CBOM files"

dependencies {
    implementation(libs.cyclonedx.core)
    testImplementation(project(":cyclonedx-export"))
    testImplementation(project(":build-integration"))
    testImplementation(libs.bouncycastle.provider)
    testRuntimeOnly(libs.junit.platform.launcher)
}

// Live tests mutate only the explicitly started local repository. Keep them out of check/test.
tasks.test {
    useJUnitPlatform { excludeTags("cbomkit-live") }
}

tasks.register<Test>("liveIntegrationTest") {
    group = "verification"
    description = "Generate and upload fixture CBOMs to the local CBOMkit stack and verify retrieval"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform { includeTags("cbomkit-live") }
    systemProperty("cbomkit.fixture.bouncycastle.version", libs.versions.bouncycastle.get())
    shouldRunAfter(tasks.test)
    doNotTrackState("This test writes to the running local CBOMkit repository")
}

// Explicit opt-in; no dependency on scanning or generation. Configuration/secrets are
// read inside the process, never interpolated into Gradle task arguments.
tasks.register<JavaExec>("uploadCbom") {
    group = "cbom"
    description = "Upload an existing validated CBOM file to the configured Mnemosyne server"
    notCompatibleWithConfigurationCache("Publication uses credentials from the task process environment")
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("net.codesup.cbom.client.MnemosyneUploadMainKt")
    workingDir(rootProject.layout.projectDirectory.asFile)
}
