package net.codesup.cbom.maven

import net.codesup.cbom.analysis.*
import net.codesup.cbom.build.*
import org.apache.maven.artifact.Artifact
import org.apache.maven.project.MavenProject
import java.nio.file.Path

internal data class MavenRuntimeClasspath(val application: ComponentIdentity, val classpath: Classpath,
                                          val edges: List<ResolvedBuildEdge>) {
    companion object {
        fun resolve(project: MavenProject, targetRelease: Int): MavenRuntimeClasspath {
            val application = mavenIdentity(project.groupId, project.artifactId, project.version)
            val output = Path.of(project.build.outputDirectory).normalized()
            val resolved = project.artifacts.filter { it.scope in setOf(Artifact.SCOPE_COMPILE, Artifact.SCOPE_RUNTIME) }
            val byFile = resolved.filter { it.file != null }.groupBy { it.file.toPath().normalized() }
            val entries = project.runtimeClasspathElements.map { Path.of(it).normalized() }.distinct().map { path ->
                if (path == output) ClasspathEntry(path, application, ClasspathRole.APPLICATION)
                else {
                    val artifact = byFile[path]?.singleOrNull()
                    ClasspathEntry(path, artifact?.let { mavenIdentity(it.groupId, it.artifactId, it.version, it.classifier) },
                        ClasspathRole.RUNTIME_DEPENDENCY)
                }
            }
            val inputPaths = entries.mapTo(HashSet()) { it.path }
            val selected = resolved.filter { it.file?.toPath()?.normalized() in inputPaths }
            val byId = selected.groupBy { it.id }.mapValues { (_, artifacts) -> artifacts.singleOrNull() }
            val edges = linkedSetOf<ResolvedBuildEdge>()
            fun path(artifact: Artifact?) = artifact?.file?.toPath()?.normalized()
            // Maven exposes a selected dependency trail per resolved artifact. Preserve the
            // adjacent links on those actual trails; do not infer direct edges from a flat closure.
            for (artifact in selected) {
                val trail = artifact.dependencyTrail.orEmpty()
                val destination = path(artifact) ?: continue
                if (trail.lastOrNull() != artifact.id) continue
                when {
                    trail.size == 2 && trail.first() == project.artifact.id -> edges += ResolvedBuildEdge(null, destination)
                    trail.size >= 3 -> {
                        val parent = path(byId[trail[trail.lastIndex - 1]])
                        if (parent != null && parent != destination) edges += ResolvedBuildEdge(parent, destination)
                    }
                }
            }
            // Direct declarations can also reach the selected winner via another trail.
            for (dependency in project.dependencies) {
                if (!dependency.scope.isNullOrBlank() && dependency.scope !in setOf(Artifact.SCOPE_COMPILE, Artifact.SCOPE_RUNTIME)) continue
                val resolvedDependency = selected.singleOrNull {
                    it.groupId == dependency.groupId && it.artifactId == dependency.artifactId &&
                        it.type == dependency.type && it.classifier.orEmpty() == dependency.classifier.orEmpty()
                }
                path(resolvedDependency)?.let { edges += ResolvedBuildEdge(null, it) }
            }
            return MavenRuntimeClasspath(application, Classpath(entries, targetRelease), edges.toList())
        }

        private fun Path.normalized() = toAbsolutePath().normalize()
    }
}
