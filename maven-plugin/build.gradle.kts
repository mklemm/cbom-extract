import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.api.artifacts.result.ResolvedArtifactResult
import org.gradle.api.artifacts.result.ResolvedComponentResult
import org.gradle.api.artifacts.result.ResolvedDependencyResult

plugins {
    id("buildsrc.convention.kotlin-library")
}

description = "Maven integration for generating and explicitly uploading CBOMs"

// Keep example application inputs and each Maven lifecycle plugin's runtime closure
// isolated from both the scanner plugin and the test runner classpath.
fun fixtureConfiguration(name: String) = configurations.create(name) {
    isCanBeConsumed = false
    isCanBeResolved = true
    attributes {
        attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
        attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
    }
}
val exampleRuntime = fixtureConfiguration("exampleRuntime")
val pdfExampleRuntime = fixtureConfiguration("pdfExampleRuntime")
val exampleCompiler = fixtureConfiguration("exampleCompiler")
val exampleResources = fixtureConfiguration("exampleResources")

dependencies {
    implementation(project(":build-integration"))
    implementation(project(":cyclonedx-export"))
    implementation(project(":cbomkit-client"))

    // Maven supplies these APIs in the plugin runtime.
    compileOnly(libs.maven.plugin.api)
    compileOnly(libs.maven.core)
    compileOnly(libs.maven.plugin.annotations)
    testImplementation(libs.maven.plugin.api)
    testImplementation(libs.maven.core)
    testImplementation(testFixtures(project(":build-integration")))
    testImplementation(libs.cyclonedx.core)
    testRuntimeOnly(libs.junit.platform.launcher)
    add(exampleRuntime.name, libs.bouncycastle.provider)
    add(exampleRuntime.name, libs.tink.core)
    add(exampleRuntime.name, libs.santuario.xmlsec)
    add(exampleRuntime.name, libs.jaxb.runtime)
    add(exampleRuntime.name, libs.nimbus.jose)
    add(exampleRuntime.name, libs.jjwt.api)
    add(exampleRuntime.name, libs.jjwt.impl)
    add(exampleRuntime.name, libs.jjwt.jackson)
    add(pdfExampleRuntime.name, libs.openhtmltopdf.pdfbox)
    add(exampleCompiler.name, libs.maven.compiler.plugin)
    add(exampleResources.name, libs.maven.resources.plugin)
}

// The explicit descriptor template is used instead of depending on Maven Plugin Tools' source
// annotation extractor (this project compiles Kotlin via Gradle). Its version follows the publication.
tasks.processResources {
    val pluginVersion = project.version.toString()
    inputs.property("pluginVersion", pluginVersion)
    filesMatching("META-INF/maven/plugin.xml") {
        filter<org.apache.tools.ant.filters.ReplaceTokens>("tokens" to mapOf("version" to pluginVersion))
    }
}

// The integration suite builds a private, offline Maven repository. Supply the actual plugin
// JAR, generated publication POM and resolved JVM runtime artifact closure, not test dependencies.
abstract class MavenFixtureArguments : CommandLineArgumentProvider {
    @get:Classpath
    abstract val runtime: ConfigurableFileCollection
    @get:Input
    abstract val artifacts: ListProperty<String>
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val pluginJar: RegularFileProperty
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val pluginPom: RegularFileProperty
    @get:Input
    abstract val version: Property<String>
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val exampleFiles: ConfigurableFileCollection
    @get:Internal
    abstract val exampleDirectory: DirectoryProperty
    @get:Classpath
    abstract val exampleDependencies: ConfigurableFileCollection
    @get:Input
    abstract val exampleRuntimeArtifacts: ListProperty<String>
    @get:Input
    abstract val exampleRuntimeEdges: ListProperty<String>
    @get:Internal
    abstract val pdfExampleDirectory: DirectoryProperty
    @get:Input
    abstract val pdfExampleRuntimeArtifacts: ListProperty<String>
    @get:Input
    abstract val pdfExampleRuntimeEdges: ListProperty<String>
    @get:Input
    abstract val exampleCompilerArtifacts: ListProperty<String>
    @get:Input
    abstract val exampleResourcesArtifacts: ListProperty<String>

    override fun asArguments(): Iterable<String> = listOf(
        "-Dcbom.maven.jar=${pluginJar.get().asFile.absolutePath}",
        "-Dcbom.maven.pom=${pluginPom.get().asFile.absolutePath}",
        "-Dcbom.maven.version=${version.get()}",
        "-Dcbom.maven.artifacts=${artifacts.get().joinToString("\n")}",
        "-Dcbom.maven.example=${exampleDirectory.get().asFile.absolutePath}",
        "-Dcbom.maven.exampleRuntime=${exampleRuntimeArtifacts.get().joinToString("\n")}",
        "-Dcbom.maven.exampleRuntimeEdges=${exampleRuntimeEdges.get().joinToString("\n")}",
        "-Dcbom.maven.pdfExample=${pdfExampleDirectory.get().asFile.absolutePath}",
        "-Dcbom.maven.pdfExampleRuntime=${pdfExampleRuntimeArtifacts.get().joinToString("\n")}",
        "-Dcbom.maven.pdfExampleRuntimeEdges=${pdfExampleRuntimeEdges.get().joinToString("\n")}",
        "-Dcbom.maven.exampleCompiler=${exampleCompilerArtifacts.get().joinToString("\n")}",
        "-Dcbom.maven.exampleResources=${exampleResourcesArtifacts.get().joinToString("\n")}",
    )

    companion object {
        fun externalRecords(resolved: Set<ResolvedArtifactResult>): List<String> = resolved.map { artifact ->
            val id = artifact.id.componentIdentifier as? ModuleComponentIdentifier
                ?: error("Expected an external Maven fixture dependency")
            listOf(id.group, id.module, id.version, artifact.file.absolutePath).joinToString("\t")
        }.sorted()

        /** Preserve application dependency trails as selected by the isolated runtime resolution. */
        fun externalEdges(root: ResolvedComponentResult): List<String> {
            val queue = ArrayDeque(listOf(root))
            val seen = mutableSetOf<org.gradle.api.artifacts.component.ComponentIdentifier>()
            val edges = linkedSetOf<String>()
            fun coordinate(id: ModuleComponentIdentifier) = listOf(id.group, id.module, id.version)
            while (queue.isNotEmpty()) {
                val from = queue.removeFirst()
                if (!seen.add(from.id)) continue
                for (dependency in from.dependencies.filterIsInstance<ResolvedDependencyResult>().filterNot { it.isConstraint }) {
                    val to = dependency.selected
                    queue.addLast(to)
                    val source = from.id as? ModuleComponentIdentifier ?: continue
                    val target = to.id as? ModuleComponentIdentifier ?: continue
                    edges += (coordinate(source) + coordinate(target)).joinToString("\t")
                }
            }
            return edges.sorted()
        }
    }
}

tasks.test {
    val group = project.group.toString()
    val version = project.version.toString()
    val runtime = configurations.runtimeClasspath.get()
    val pomTask = tasks.named<GenerateMavenPom>("generatePomFileForMavenJavaPublication")
    val example = rootProject.layout.projectDirectory.dir("examples/maven-jca-bouncycastle")
    val pdfExample = rootProject.layout.projectDirectory.dir("examples/maven-indirect-crypto")
    dependsOn(pomTask)
    jvmArgumentProviders.add(objects.newInstance<MavenFixtureArguments>().apply {
        this.runtime.from(runtime)
        this.version.set(version)
        pluginJar.set(tasks.jar.flatMap { it.archiveFile })
        pluginPom.set(layout.buildDirectory.file("publications/mavenJava/pom-default.xml"))
        exampleDirectory.set(example)
        pdfExampleDirectory.set(pdfExample)
        exampleFiles.from(listOf(example, pdfExample).map { directory ->
            project.fileTree(directory.asFile) { include("pom.xml", "src/**") }
        })
        exampleDependencies.from(exampleRuntime, pdfExampleRuntime, exampleCompiler, exampleResources)
        exampleRuntimeArtifacts.set(exampleRuntime.incoming.artifacts.resolvedArtifacts.map { MavenFixtureArguments.externalRecords(it) })
        exampleRuntimeEdges.set(exampleRuntime.incoming.resolutionResult.rootComponent.map { MavenFixtureArguments.externalEdges(it) })
        pdfExampleRuntimeArtifacts.set(pdfExampleRuntime.incoming.artifacts.resolvedArtifacts.map { MavenFixtureArguments.externalRecords(it) })
        pdfExampleRuntimeEdges.set(pdfExampleRuntime.incoming.resolutionResult.rootComponent.map { MavenFixtureArguments.externalEdges(it) })
        exampleCompilerArtifacts.set(exampleCompiler.incoming.artifacts.resolvedArtifacts.map { MavenFixtureArguments.externalRecords(it) })
        exampleResourcesArtifacts.set(exampleResources.incoming.artifacts.resolvedArtifacts.map { MavenFixtureArguments.externalRecords(it) })
        artifacts.set(runtime.incoming.artifacts.resolvedArtifacts.map { resolved ->
            resolved.map { artifact ->
                val coordinate = when (val id = artifact.id.componentIdentifier) {
                    is ModuleComponentIdentifier -> listOf(id.group, id.module, id.version)
                    is ProjectComponentIdentifier -> listOf(group, id.projectPath.substringAfterLast(':'), version)
                    else -> error("Unexpected plugin runtime component")
                }
                (coordinate + artifact.file.absolutePath).joinToString("\t")
            }.sorted()
        })
    })
}
