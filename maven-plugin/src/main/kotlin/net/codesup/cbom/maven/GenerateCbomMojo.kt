package net.codesup.cbom.maven

import net.codesup.cbom.analysis.InterproceduralOptions
import net.codesup.cbom.analysis.parseEntrypoint
import net.codesup.cbom.analysis.ClasspathEntry
import net.codesup.cbom.analysis.ClasspathRole
import net.codesup.cbom.analysis.ConfigurationInputs
import net.codesup.cbom.build.BuildGeneration
import net.codesup.cbom.build.BuildGenerationRequest
import net.codesup.cbom.cache.CacheMode
import net.codesup.cbom.scanner.AnalysisBoundary
import net.codesup.cbom.scanner.ImplementationTraceOptions
import org.apache.maven.plugin.AbstractMojo
import org.apache.maven.plugin.MojoExecutionException
import org.apache.maven.plugins.annotations.LifecyclePhase
import org.apache.maven.plugins.annotations.Mojo
import org.apache.maven.plugins.annotations.Parameter
import org.apache.maven.plugins.annotations.ResolutionScope
import org.apache.maven.project.MavenProject
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale

@Mojo(name = "generate", defaultPhase = LifecyclePhase.PROCESS_CLASSES,
    requiresDependencyResolution = ResolutionScope.RUNTIME, threadSafe = true)
class GenerateCbomMojo : AbstractMojo() {
    @Parameter(defaultValue = "\${project}", readonly = true, required = true)
    private lateinit var project: MavenProject
    @Parameter(defaultValue = "\${project.build.directory}/reports/cbom.json", property = "cbom.outputFile")
    private lateinit var outputFile: File
    @Parameter(defaultValue = "\${project.build.directory}/cbom-cache", property = "cbom.cacheDirectory")
    private lateinit var cacheDirectory: File
    @Parameter(defaultValue = "true", property = "cbom.cacheEnabled")
    private var cacheEnabled = true
    @Parameter(defaultValue = "READ_WRITE", property = "cbom.cacheMode")
    private var cacheMode = "READ_WRITE"
    @Parameter(property = "cbom.targetJavaRelease")
    private var targetJavaRelease: Int? = null
    @Parameter(defaultValue = "true", property = "cbom.includeJdk")
    private var includeJdk = true
    @Parameter
    private var additionalApiDependencies: List<String> = emptyList()
    @Parameter
    private var additionalApiJars: List<File> = emptyList()
    @Parameter
    private var providedArtifacts: List<File> = emptyList()
    @Parameter
    private var implementationArtifacts: List<File> = emptyList()
    @Parameter
    private var implementationPackagePrefixes: List<String> = emptyList()
    @Parameter(defaultValue = "true", property = "cbom.traceJdkBodies")
    private var traceJdkBodies = true
    @Parameter(defaultValue = "24", property = "cbom.maxTraceDepth")
    private var maxTraceDepth = 24
    @Parameter(defaultValue = "2000", property = "cbom.maxTraceMethods")
    private var maxTraceMethods = 2_000
    @Parameter(defaultValue = "false", property = "cbom.interprocedural")
    private var interprocedural = false
    @Parameter
    private var entryPoints: List<String> = emptyList()
    @Parameter(defaultValue = "6", property = "cbom.interproceduralMaxDepth")
    private var interproceduralMaxDepth = 6
    @Parameter(defaultValue = "4", property = "cbom.interproceduralMaxRecursiveVisits")
    private var interproceduralMaxRecursiveVisits = 4
    @Parameter(defaultValue = "8", property = "cbom.interproceduralMaxDispatchTargets")
    private var interproceduralMaxDispatchTargets = 8
    @Parameter(defaultValue = "false", property = "cbom.resolveConfiguration")
    private var resolveConfiguration = false
    @Parameter
    private var analysisSystemProperties: Map<String, String> = emptyMap()
    @Parameter(defaultValue = "false", property = "cbom.skip")
    private var skip = false

    override fun execute() {
        if (skip || project.packaging == "pom") {
            log.info("Skipping CBOM generation for ${project.artifactId}")
            return
        }
        val classes = Path.of(project.build.outputDirectory)
        if (!Files.isDirectory(classes)) throw MojoExecutionException(
            "Compiled main output is unavailable; run the compile lifecycle before cbom:generate ($classes)")
        try {
            val resolved = MavenRuntimeClasspath.resolve(project, javaRelease())
            val paths = resolved.classpath.entries.mapTo(HashSet()) { it.path.toAbsolutePath().normalize() }
            val provided = providedArtifacts.map { it.toPath().toAbsolutePath().normalize() }
                .filter { paths.add(it) }.map { ClasspathEntry(it, role = ClasspathRole.PROVIDED) }
            val classpath = resolved.classpath.copy(entries = resolved.classpath.entries + provided)
            val result = BuildGeneration.generate(BuildGenerationRequest(
                application = resolved.application,
                classpath = classpath,
                dependencies = resolved.edges,
                output = outputFile.toPath(),
                additionalApiDependencies = additionalApiDependencies,
                boundary = AnalysisBoundary(implementationArtifacts = implementationArtifacts.mapTo(HashSet()) { it.toPath() },
                    implementationPackagePrefixes = implementationPackagePrefixes.toSet(),
                    trace = ImplementationTraceOptions(maxTraceDepth, maxTraceMethods, traceJdkBodies),
                    interprocedural = InterproceduralOptions(enabled = interprocedural, maxDepth = interproceduralMaxDepth,
                        maxRecursiveVisits = interproceduralMaxRecursiveVisits, maxDispatchTargets = interproceduralMaxDispatchTargets,
                        entryPoints = entryPoints.map(::parseEntrypoint).toSet())),
                includeJdk = includeJdk,
                cacheDirectory = cacheDirectory.toPath().takeIf { cacheEnabled },
                cacheMode = CacheMode.valueOf(cacheMode.uppercase(Locale.ROOT)),
                additionalApiJars = additionalApiJars.map { it.toPath() },
                configuration = ConfigurationInputs(resolveConfiguration, analysisSystemProperties)))
            result.scan.cacheStatistics?.let {
                log.info("CBOM analysis cache: ${it.hits} hits, ${it.misses} misses, ${it.writes} writes")
                if (it.configurationDependentResultsBypassed)
                    log.info("Configuration-dependent evidence was recomputed; only declaration indexes are cache-eligible.")
            }
            log.info("CBOM generated at ${result.output} (${result.scan.artifacts.size} artifacts, " +
                "${result.scan.cryptoInventory.findings.size} findings, ${result.scan.diagnostics.size} diagnostics)")
        } catch (failure: Exception) {
            throw MojoExecutionException("CBOM generation failed", failure)
        }
    }

    private fun javaRelease(): Int {
        targetJavaRelease?.let { return it }
        val properties = project.properties
        val compiler = project.getGoalConfiguration("org.apache.maven.plugins", "maven-compiler-plugin", "default-compile", "compile")
        fun configured(name: String): String? = compiler?.getChild(name)?.value?.let { value ->
            if (value.startsWith("\${") && value.endsWith("}")) properties.getProperty(value.substring(2, value.length - 1))
            else value
        }
        return listOf(configured("release"), properties.getProperty("maven.compiler.release"),
            configured("target"), properties.getProperty("maven.compiler.target"))
            .firstNotNullOfOrNull { it?.removePrefix("1.")?.toIntOrNull() } ?: Runtime.version().feature()
    }
}
