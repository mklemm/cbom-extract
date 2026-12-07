package net.codesup.cbom.gradle

import net.codesup.cbom.analysis.*
import net.codesup.cbom.build.*
import org.gradle.api.artifacts.component.ComponentIdentifier
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.api.artifacts.result.ResolvedArtifactResult
import org.gradle.api.artifacts.result.ResolvedComponentResult
import org.gradle.api.artifacts.result.ResolvedDependencyResult
import java.io.Serializable
import java.nio.file.Path

/** Detached selection metadata. Do not retain Gradle's Project/Configuration in the task action. */
internal data class RuntimeArtifact(val file: String, val group: String?, val name: String?, val version: String?) : Serializable {
    fun entry() = ClasspathEntry(Path.of(file), if (group != null && name != null) mavenIdentity(group, name, version) else null,
        ClasspathRole.RUNTIME_DEPENDENCY)
}

internal data class RuntimeEdge(val from: String?, val to: String) : Serializable {
    fun edge() = ResolvedBuildEdge(from?.let(Path::of), Path.of(to))
}

internal data class ResolvedRuntime(val artifacts: List<RuntimeArtifact>, val edges: List<RuntimeEdge>) : Serializable {
    companion object {
        fun snapshot(root: ResolvedComponentResult, resolvedArtifacts: Set<ResolvedArtifactResult>): ResolvedRuntime {
            val components = linkedMapOf<ComponentIdentifier, ResolvedComponentResult>()
            val queue = ArrayDeque(listOf(root))
            while (queue.isNotEmpty()) {
                val current = queue.removeFirst()
                if (components.putIfAbsent(current.id, current) != null) continue
                current.dependencies.filterIsInstance<ResolvedDependencyResult>()
                    .filterNot { it.isConstraint }.forEach { queue += it.selected }
            }
            val artifacts = resolvedArtifacts.map { artifact ->
                val id = artifact.id.componentIdentifier
                val module = components[id]?.moduleVersion
                when (id) {
                    is ModuleComponentIdentifier -> RuntimeArtifact(artifact.file.absolutePath, id.group, id.module, id.version)
                    is ProjectComponentIdentifier -> RuntimeArtifact(artifact.file.absolutePath,
                        module?.group?.takeUnless { it == "unspecified" }, module?.name,
                        module?.version?.takeUnless { it == "unspecified" })
                    else -> RuntimeArtifact(artifact.file.absolutePath, null, null, null)
                }
            }
            val paths = resolvedArtifacts.groupBy { it.id.componentIdentifier }
                .mapValues { (_, files) -> files.map { it.file.absolutePath }.distinct() }
            val edges = components.values.flatMap { source ->
                // Component edges do not establish which individual artifact of a
                // multi-artifact variant owns the edge. Leave those endpoints partial.
                val from: List<String?> = if (source.id == root.id) listOf(null)
                else listOfNotNull(paths[source.id]?.singleOrNull())
                source.dependencies.filterIsInstance<ResolvedDependencyResult>().filterNot { it.isConstraint }.flatMap { dependency ->
                    val to = paths[dependency.selected.id]?.singleOrNull()
                    if (to == null) emptyList() else from.filter { it != to }.map { caller -> RuntimeEdge(caller, to) }
                }
            }.distinct()
            return ResolvedRuntime(artifacts, edges)
        }
    }
}
