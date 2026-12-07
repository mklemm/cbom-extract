import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier

plugins {
    id("buildsrc.convention.kotlin-library")
}

description = "Standalone scanner and artifact/classpath orchestration"

val fixtureRuntime by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
    attributes {
        attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
        attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
    }
}
val fixtureExtension by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
}

// Dedicated real-library fixture classpath; never put these APIs on scanner production classpath.
val phase9FixtureRuntime by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
    attributes {
        attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
        attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
    }
}

dependencies {
    api(project(":analysis-api"))
    api(project(":crypto-model"))
    api(project(":crypto-rules-api"))
    api(project(":analysis-cache"))
    implementation(project(":bytecode-analysis"))
    implementation(project(":crypto-rules-jca"))
    implementation(project(":crypto-rules-bouncycastle"))
    implementation(project(":crypto-rules-jsse"))
    implementation(project(":crypto-rules-tink"))
    implementation(project(":crypto-rules-santuario"))
    implementation(project(":crypto-rules-jose"))
    phase9FixtureRuntime(libs.bouncycastle.provider)
    phase9FixtureRuntime(libs.tink.core)
    phase9FixtureRuntime(libs.santuario.xmlsec)
    phase9FixtureRuntime(libs.nimbus.jose)
    phase9FixtureRuntime(libs.jjwt.api)
    phase9FixtureRuntime(libs.jjwt.impl)
    // Explicit, isolated production-like fixture artifacts; not the test runner's classpath.
    fixtureRuntime(project(":test-fixtures"))
    fixtureExtension(project(path = ":test-fixtures", configuration = "extensionJar"))
    testRuntimeOnly(libs.junit.platform.launcher)
    testImplementation(libs.asm.core)
    testImplementation(project(":cyclonedx-export"))
    testImplementation(libs.cyclonedx.core)
}

abstract class RuleFixtureArguments : CommandLineArgumentProvider {
    @get:Classpath
    abstract val runtime: ConfigurableFileCollection

    @get:Input
    abstract val components: ListProperty<String>

    override fun asArguments(): Iterable<String> = listOf(
        "-Dcbom.phase9.runtime=${runtime.asPath}",
        "-Dcbom.phase9.components=${components.get().joinToString("\n")}",
    )
}

abstract class FixtureClasspathArguments : CommandLineArgumentProvider {
    @get:Classpath
    abstract val runtime: ConfigurableFileCollection

    @get:Classpath
    abstract val extension: ConfigurableFileCollection

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val application: RegularFileProperty

    @get:Input
    abstract val resolvedComponents: ListProperty<String>

    override fun asArguments(): Iterable<String> = listOf(
        "-Dcbom.fixture.runtime=${runtime.asPath}",
        "-Dcbom.fixture.extension=${extension.singleFile.absolutePath}",
        "-Dcbom.fixture.application=${application.get().asFile.absolutePath}",
        "-Dcbom.fixture.components=${resolvedComponents.get().joinToString("\n")}",
    )
}

tasks.test {
    jvmArgumentProviders.add(objects.newInstance<RuleFixtureArguments>().apply {
        runtime.from(phase9FixtureRuntime)
        components.set(phase9FixtureRuntime.incoming.artifacts.resolvedArtifacts.map { artifacts ->
            artifacts.mapNotNull { artifact ->
                val component = artifact.id.componentIdentifier as? ModuleComponentIdentifier ?: return@mapNotNull null
                listOf(artifact.file.absolutePath, component.group, component.module, component.version).joinToString("\t")
            }.sorted()
        })
    })
    jvmArgumentProviders.add(objects.newInstance<FixtureClasspathArguments>().apply {
        runtime.from(fixtureRuntime)
        extension.from(fixtureExtension)
        // Identify the fixture app by its project component rather than its archive basename.
        // Phase 8 gives the published modules versioned artifact coordinates.
        application.fileProvider(fixtureRuntime.incoming.artifacts.resolvedArtifacts.map { artifacts ->
            artifacts.single { (it.id.componentIdentifier as? ProjectComponentIdentifier)?.projectPath == ":test-fixtures" }.file
        })
        // Use the build system's actual resolved component identities, not filename heuristics.
        resolvedComponents.set(fixtureRuntime.incoming.artifacts.resolvedArtifacts.map { artifacts ->
            artifacts.mapNotNull { artifact ->
                val component = artifact.id.componentIdentifier as? ModuleComponentIdentifier ?: return@mapNotNull null
                listOf(artifact.file.absolutePath, component.group, component.module, component.version).joinToString("\t")
            }.sorted()
        })
    })
    testLogging.showStandardStreams = true
}
