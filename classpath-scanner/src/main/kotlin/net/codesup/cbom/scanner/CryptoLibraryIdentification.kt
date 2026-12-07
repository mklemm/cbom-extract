package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.Classpath
import net.codesup.cbom.analysis.ClasspathEntry
import net.codesup.cbom.rules.CryptoKnowledgeBase
import java.nio.file.Path

/** Resolved libraries are present, not necessarily used. Only later call discovery produces usage evidence. */
data class ApiAnalysisPlan(
    /** Complete resolved classpath for declaration resolution and implementation tracing. */
    val classpath: Classpath,
    val identifiedLibraries: List<ClasspathEntry>,
    val searchTargets: List<ApiTarget>,
    /** Ordered application and non-crypto dependency artifacts eligible as search roots. */
    val searchScope: Classpath,
    val boundary: AnalysisBoundary,
) {
    init {
        require(searchScope.targetJavaRelease == classpath.targetJavaRelease) { "Search scope must use the resolved classpath's Java release" }
        val resolvedPaths = classpath.entries.mapTo(HashSet()) { it.path.toAbsolutePath().normalize() }
        require(searchScope.entries.all { it.path.toAbsolutePath().normalize() in resolvedPaths }) {
            "Every search-scope artifact must belong to the resolved classpath"
        }
    }
}

/**
 * Preliminary step after Maven/Gradle dependency resolution. Uses component metadata only,
 * never scans or resolves dependencies itself. Extend the catalog with additional known API dependencies.
 */
object CryptoLibraryIdentification {
    fun identify(
        classpath: Classpath,
        additionalApiDependencies: List<ApiTarget.Dependency> = emptyList(),
        boundary: AnalysisBoundary = AnalysisBoundary(),
        includeJdk: Boolean = true,
        knowledgeBase: CryptoKnowledgeBase = StandardCryptoKnowledgeBase.DEFAULT,
        additionalApiJars: List<Path> = emptyList(),
    ): ApiAnalysisPlan {
        val knownLibraries = classpath.entries.filter { entry ->
            val component = entry.component
            component != null && knowledgeBase.identifies(component) &&
                entry.path.fileName.toString().endsWith(".jar", ignoreCase = true)
        }
        val configuredLibraries = classpath.entries.filter { entry ->
            entry.path.fileName.toString().endsWith(".jar", ignoreCase = true) && additionalApiDependencies.any { selector ->
                val component = entry.component
                component != null && component.group == selector.group && component.name == selector.name &&
                    (selector.version == null || component.version == selector.version)
            }
        }
        val selectedPaths = additionalApiJars.mapTo(HashSet()) { it.toAbsolutePath().normalize() }
        val explicitLibraries = classpath.entries.filter { entry ->
            entry.path.toAbsolutePath().normalize() in selectedPaths &&
                entry.path.fileName.toString().endsWith(".jar", ignoreCase = true)
        }
        val identified = (knownLibraries + configuredLibraries + explicitLibraries).distinct()
        // Known libraries are selected by their exact resolved path, avoiding filename/version guesses.
        // Keep configured dependency selectors so the scanner can report absent or ambiguous selections.
        val targets = (if (includeJdk) listOf(ApiTarget.JdkCrypto) else emptyList()) +
            knownLibraries.map { ApiTarget.Jar(it.path) } + additionalApiDependencies + additionalApiJars.map { ApiTarget.Jar(it) }
        val implementationPaths = (boundary.implementationArtifacts + identified.map { it.path })
            .mapTo(HashSet()) { it.toAbsolutePath().normalize() }
        val configuredClients = boundary.clientArtifacts?.mapTo(HashSet()) { it.toAbsolutePath().normalize() }
        val scope = classpath.entries.filter { entry ->
            val path = entry.path.toAbsolutePath().normalize()
            path !in implementationPaths && (configuredClients == null || path in configuredClients)
        }
        return ApiAnalysisPlan(classpath, identified, targets.distinct(), Classpath(scope, classpath.targetJavaRelease),
            boundary.copy(implementationArtifacts = implementationPaths,
                clientArtifacts = scope.mapTo(HashSet()) { it.path }))
    }
}
