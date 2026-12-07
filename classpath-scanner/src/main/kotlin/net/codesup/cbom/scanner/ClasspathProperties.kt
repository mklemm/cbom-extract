package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.ConfigurationResourceLocation
import net.codesup.cbom.analysis.PropertiesResource
import net.codesup.cbom.analysis.ClasspathEntry
import net.codesup.cbom.analysis.ClasspathRole
import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.util.Properties
import java.util.jar.JarFile
import java.util.zip.ZipFile

/** Snapshot only explicitly referenced classpath resources. No classloader, network or host paths. */
internal class ClasspathProperties(artifacts: List<ScannedArtifact>, private val release: Int,
                                   resourceDirectories: List<ClasspathEntry>) {
    private val roots = artifacts.map { it.kind to it.entry }.toMutableList().apply {
        val existing = mapTo(HashSet()) { it.second.path }
        addAll(indexOfLast { it.second.role == ClasspathRole.APPLICATION } + 1,
            resourceDirectories.map { entry -> entry.copy(path = entry.path.toAbsolutePath().normalize()) }
                .filter { existing.add(it.path) }.map { ArtifactKind.CLASS_DIRECTORY to it })
    }
    private val snapshots = linkedMapOf<String, PropertiesResource?>()

    fun find(name: String): PropertiesResource? {
        if (name.length > 512 || !name.endsWith(".properties") || name.split('/').any {
                it == "." || it == ".." || !it.matches(Regex("[A-Za-z0-9_$.\\-]+"))
            }) return null
        if (snapshots.containsKey(name)) return snapshots[name]
        if (snapshots.size >= 64) return null
        return lookup(name).also { snapshots[name] = it }
    }

    private fun lookup(name: String): PropertiesResource? {
        for ((kind, artifact) in roots) {
            try {
                val (entry, bytes) = when (kind) {
                    ArtifactKind.CLASS_DIRECTORY -> {
                        var path = artifact.path
                        for (segment in name.split('/')) {
                            path = path.resolve(segment)
                            if (Files.isSymbolicLink(path)) return null
                        }
                        if (!Files.exists(path, NOFOLLOW_LINKS)) continue
                        if (!Files.isRegularFile(path, NOFOLLOW_LINKS)) return null
                        name to Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(MAX_BYTES + 1) }
                    }
                    ArtifactKind.JAR -> {
                        val read = JarFile(artifact.path.toFile(), false, ZipFile.OPEN_READ,
                            Runtime.Version.parse(release.toString())).use { jar ->
                            val resource = jar.getJarEntry(name) ?: return@use null
                            if (resource.isDirectory) return null
                            resource.realName to jar.getInputStream(resource).use { it.readNBytes(MAX_BYTES + 1) }
                        }
                        read ?: continue
                    }
                }
                if (bytes.size > MAX_BYTES) return null
                val properties = Properties().apply { ByteArrayInputStream(bytes).use { load(it) } }
                return PropertiesResource(
                    ConfigurationResourceLocation(kind.name, artifact.path.toString(), entry,
                        artifact.component, artifact.role),
                    properties.stringPropertyNames().associateWith { properties.getProperty(it) })
            } catch (_: Exception) {
                // An unreadable earlier resource may shadow later definitions; do not guess.
                return null
            }
        }
        return null
    }

    private companion object { const val MAX_BYTES = 64 * 1024 }
}
