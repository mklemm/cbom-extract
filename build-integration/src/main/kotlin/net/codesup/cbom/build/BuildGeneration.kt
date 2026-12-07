package net.codesup.cbom.build

import com.github.packageurl.MalformedPackageURLException
import com.github.packageurl.PackageURL
import net.codesup.cbom.analysis.*
import net.codesup.cbom.cache.*
import net.codesup.cbom.export.*
import net.codesup.cbom.scanner.*
import java.nio.file.Path
import java.util.TreeMap

/** Build-tool supplied direct edge. Null source identifies the application component. */
data class ResolvedBuildEdge(val from: Path?, val to: Path)

/** Local generation inputs, independent of Gradle and Maven execution types. */
data class BuildGenerationRequest(
    val application: ComponentIdentity,
    val classpath: Classpath,
    val dependencies: List<ResolvedBuildEdge>,
    val output: Path,
    val additionalApiDependencies: List<String> = emptyList(),
    val boundary: AnalysisBoundary = AnalysisBoundary(),
    val includeJdk: Boolean = true,
    val cacheDirectory: Path? = null,
    val cacheMode: CacheMode = CacheMode.READ_WRITE,
    val additionalApiJars: List<Path> = emptyList(),
    val configuration: ConfigurationInputs = ConfigurationInputs.DISABLED,
)

data class BuildGenerationResult(val output: Path, val scan: ScanResult)

/** The adapters resolve artifacts; this workflow identifies APIs, scans, and validates local output. */
object BuildGeneration {
    fun generate(request: BuildGenerationRequest): BuildGenerationResult {
        val outputPath = request.output.normalized()
        require(request.classpath.entries.none { entry -> entry.path.normalized() == outputPath }) {
            "The CBOM output must not overwrite a classpath artifact"
        }
        val selectors = request.additionalApiDependencies.map(::dependencySelector)
        val plan = CryptoLibraryIdentification.identify(request.classpath, selectors, request.boundary, request.includeJdk,
            additionalApiJars = request.additionalApiJars)
        val scan = ClasspathScanner(cache = request.cacheDirectory?.let(::PersistentAnalysisCache))
            .scan(plan, cacheMode = request.cacheMode, configuration = request.configuration)
        val artifacts = scan.artifacts.map { it.provenance() }
        val byPath = scan.artifacts.groupBy { it.entry.path }.mapValues { (_, entries) ->
            entries.map { it.provenance() }.distinct().singleOrNull()
        }
        // The exporter coalesces identical binary/component identities. Never emit self-edges
        // or invent endpoints for unavailable artifacts or ambiguous mappings.
        val dependencies = request.dependencies.mapNotNull { edge ->
            val to = byPath[edge.to.normalized()] ?: return@mapNotNull null
            val from = edge.from?.let { byPath[it.normalized()] ?: return@mapNotNull null }
            if (from != null && from.copy(location = null, role = null) == to.copy(location = null, role = null))
                return@mapNotNull null
            if (from == null && to.role == ClasspathRole.APPLICATION) return@mapNotNull null
            SoftwareDependency(from?.let { SoftwareReference.Artifact(it) } ?: SoftwareReference.Application,
                SoftwareReference.Artifact(to))
        }.distinct()
        val output = CycloneDxExporter().write(CbomExportInput(request.application, scan.cryptoInventory,
            artifacts, dependencies = dependencies,
            diagnostics = scan.diagnostics.map { ExportDiagnostic(it.code.name, it.location, it.message) }), outputPath)
        return BuildGenerationResult(output, scan)
    }

    fun dependencySelector(coordinates: String): ApiTarget.Dependency {
        val parts = coordinates.split(':')
        require(parts.size in 2..3 && parts.all { it.isNotBlank() && it == it.trim() }) {
            "Crypto API dependency selectors must be group:name or group:name:version"
        }
        return ApiTarget.Dependency(parts[0], parts[1], parts.getOrNull(2))
    }
}

/** Create a PURL only from actual resolved GAV; never derive coordinates from a filename. */
fun mavenIdentity(group: String, name: String, version: String?, classifier: String? = null): ComponentIdentity {
    val purl = if (group.isBlank() || name.isBlank() || version.isNullOrBlank()) null else try {
        val qualifiers = TreeMap<String, String>()
        if (!classifier.isNullOrBlank()) qualifiers["classifier"] = classifier
        PackageURL("maven", group, name, version, qualifiers, null).canonicalize()
    } catch (_: MalformedPackageURLException) { null }
    return ComponentIdentity(group, name, version, purl)
}

private fun Path.normalized() = toAbsolutePath().normalize()
