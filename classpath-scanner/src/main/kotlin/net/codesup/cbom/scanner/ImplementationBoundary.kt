package net.codesup.cbom.scanner

import java.nio.file.Path

internal class ImplementationBoundary(private val configuration: AnalysisBoundary,
                                      inferredTargets: Set<ScannedArtifact>) {
    private val implementationPaths = configuration.implementationArtifacts.mapTo(HashSet(), ::normalize)
    private val clientPaths = configuration.clientArtifacts?.mapTo(HashSet(), ::normalize)
    private val targetArtifacts = if (configuration.inferWholeTargetArtifacts) inferredTargets else emptySet()
    private val prefixes = configuration.implementationPackagePrefixes.map { it.replace('.', '/').trim('/') + "/" }

    fun implementation(entry: IndexedClass): Boolean = entry.jdkPath != null || entry.targets.isNotEmpty() ||
        entry.artifact in targetArtifacts || entry.artifact?.entry?.path in implementationPaths ||
        prefixes.any { entry.description.name.startsWith(it) }

    fun client(entry: IndexedClass): Boolean = entry.artifact != null && !implementation(entry) &&
        (clientPaths == null || entry.artifact.entry.path in clientPaths)

    fun summarize(artifacts: List<ScannedArtifact>, definitions: Collection<IndexedClass>): List<ArtifactBoundary> {
        val byArtifact = definitions.groupBy { it.artifact }
        return artifacts.map { artifact ->
            val entries = byArtifact[artifact].orEmpty()
            val implementations = entries.count(::implementation)
            val clients = entries.count(::client)
            ArtifactBoundary(artifact, clients, implementations, entries.size - implementations - clients)
        }
    }

    private fun normalize(path: Path) = path.toAbsolutePath().normalize()
}
