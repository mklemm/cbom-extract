package net.codesup.cbom.gradle

import net.codesup.cbom.analysis.*
import net.codesup.cbom.analysis.Classpath as ScanClasspath
import net.codesup.cbom.build.*
import net.codesup.cbom.cache.CacheMode
import net.codesup.cbom.scanner.*
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.provider.MapProperty
import org.gradle.api.tasks.*

/** Always execute the scanner so its content-addressed cache and current scanner JDK govern reuse. */
@UntrackedTask(because = "Uses the analysis cache; keep previous CBOM intact until a fresh valid document is ready")
abstract class GenerateCbomTask : DefaultTask() {
    @get:InputFiles @get:PathSensitive(PathSensitivity.ABSOLUTE)
    abstract val mainClasses: ConfigurableFileCollection
    @get:InputFiles @get:PathSensitive(PathSensitivity.ABSOLUTE)
    abstract val mainResources: ConfigurableFileCollection
    @get:InputFiles @get:PathSensitive(PathSensitivity.ABSOLUTE)
    abstract val runtimeFiles: ConfigurableFileCollection
    @get:Internal
    internal abstract val runtime: Property<ResolvedRuntime>
    @get:Input abstract val applicationGroup: Property<String>
    @get:Input abstract val applicationName: Property<String>
    @get:Input @get:Optional abstract val applicationVersion: Property<String>
    @get:OutputFile abstract val outputFile: RegularFileProperty
    @get:Internal abstract val cacheDirectory: DirectoryProperty
    @get:Input abstract val cacheEnabled: Property<Boolean>
    @get:Input abstract val cacheMode: Property<CacheMode>
    @get:Input abstract val targetJavaRelease: Property<Int>
    @get:Input abstract val includeJdk: Property<Boolean>
    @get:Input abstract val additionalApiDependencies: ListProperty<String>
    @get:InputFiles @get:PathSensitive(PathSensitivity.ABSOLUTE) abstract val additionalApiJars: ConfigurableFileCollection
    @get:InputFiles @get:PathSensitive(PathSensitivity.ABSOLUTE) abstract val providedArtifacts: ConfigurableFileCollection
    @get:InputFiles @get:PathSensitive(PathSensitivity.ABSOLUTE) abstract val implementationArtifacts: ConfigurableFileCollection
    @get:Input abstract val implementationPackagePrefixes: ListProperty<String>
    @get:Input abstract val traceJdkBodies: Property<Boolean>
    @get:Input abstract val maxTraceDepth: Property<Int>
    @get:Input abstract val maxTraceMethods: Property<Int>
    @get:Input abstract val interprocedural: Property<Boolean>
    @get:Input abstract val entryPoints: ListProperty<String>
    @get:Input abstract val interproceduralMaxDepth: Property<Int>
    @get:Input abstract val interproceduralMaxRecursiveVisits: Property<Int>
    @get:Input abstract val interproceduralMaxDispatchTargets: Property<Int>
    @get:Input abstract val resolveConfiguration: Property<Boolean>
    @get:Internal abstract val analysisSystemProperties: MapProperty<String, String>

    @TaskAction
    fun generate() {
        // Use the runtime configuration's actual artifact order, not a component sort or classloader.
        val selected = runtime.get()
        val metadata = selected.artifacts.groupBy { it.file }
        val application = mavenIdentity(applicationGroup.get(), applicationName.get(), applicationVersion.orNull)
        val resolved = mainClasses.files.filter { it.isDirectory }.map {
            ClasspathEntry(it.toPath(), application, ClasspathRole.APPLICATION)
        } + runtimeFiles.files.map { file ->
            metadata[file.absolutePath]?.distinct()?.singleOrNull()?.entry() ?:
                ClasspathEntry(file.toPath(), role = ClasspathRole.RUNTIME_DEPENDENCY)
        }
        val existingPaths = resolved.mapTo(HashSet()) { it.path.toAbsolutePath().normalize() }
        val entries = resolved + providedArtifacts.files.map { it.toPath().toAbsolutePath().normalize() }
            .filter { existingPaths.add(it) }.map { ClasspathEntry(it, role = ClasspathRole.PROVIDED) }
        try {
            val result = BuildGeneration.generate(BuildGenerationRequest(
                application = application,
                classpath = ScanClasspath(entries, targetJavaRelease.get()),
                dependencies = selected.edges.map { it.edge() },
                output = outputFile.get().asFile.toPath(),
                additionalApiDependencies = additionalApiDependencies.get(),
                boundary = AnalysisBoundary(implementationArtifacts = implementationArtifacts.files.mapTo(HashSet()) { it.toPath() },
                    implementationPackagePrefixes = implementationPackagePrefixes.get().toSet(),
                    trace = ImplementationTraceOptions(maxTraceDepth.get(), maxTraceMethods.get(), traceJdkBodies.get()),
                    interprocedural = InterproceduralOptions(enabled = interprocedural.get(), maxDepth = interproceduralMaxDepth.get(),
                        maxRecursiveVisits = interproceduralMaxRecursiveVisits.get(), maxDispatchTargets = interproceduralMaxDispatchTargets.get(),
                        entryPoints = entryPoints.get().map(::parseEntrypoint).toSet())),
                includeJdk = includeJdk.get(),
                cacheDirectory = cacheDirectory.orNull?.asFile?.toPath()?.takeIf { cacheEnabled.get() },
                cacheMode = cacheMode.get(),
                additionalApiJars = additionalApiJars.files.map { it.toPath() },
                configuration = ConfigurationInputs(resolveConfiguration.get(), analysisSystemProperties.get(),
                    mainResources.files.filter { it.isDirectory }.map {
                        ClasspathEntry(it.toPath(), application, ClasspathRole.APPLICATION)
                    })))
            result.scan.cacheStatistics?.let {
                logger.lifecycle("CBOM analysis cache: ${it.hits} hits, ${it.misses} misses, ${it.writes} writes")
                if (it.configurationDependentResultsBypassed)
                    logger.lifecycle("Configuration-dependent evidence was recomputed; only declaration indexes are cache-eligible.")
            }
            logger.lifecycle("CBOM generated at ${result.output} (${result.scan.artifacts.size} artifacts, " +
                "${result.scan.cryptoInventory.findings.size} findings, ${result.scan.diagnostics.size} diagnostics)")
        } catch (failure: Exception) {
            throw GradleException("CBOM generation failed", failure)
        }
    }
}
