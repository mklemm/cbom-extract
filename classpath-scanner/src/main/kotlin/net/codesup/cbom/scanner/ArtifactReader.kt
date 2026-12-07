package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.ClasspathEntry
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.jar.JarFile
import java.util.zip.ZipFile

internal class ArtifactReader(private val release: Int, private val maxClassBytes: Int) {
    fun identify(entry: ClasspathEntry, report: (ScanDiagnostic) -> Unit): ScannedArtifact? {
        val normalized = entry.copy(path = entry.path.toAbsolutePath().normalize())
        val path = normalized.path
        return try {
            when {
                Files.isDirectory(path) -> ScannedArtifact(normalized, ArtifactKind.CLASS_DIRECTORY, directoryHash(path))
                Files.isRegularFile(path) && path.fileName.toString().endsWith(".jar", ignoreCase = true) -> {
                    val digest = MessageDigest.getInstance("SHA-256")
                    Files.newInputStream(path).use { update(digest, it) }
                    ScannedArtifact(normalized, ArtifactKind.JAR, HexFormat.of().formatHex(digest.digest()))
                }
                else -> {
                    report(ScanDiagnostic(DiagnosticCode.UNSUPPORTED_ENTRY, path.toString(), "Expected a class directory or JAR"))
                    null
                }
            }
        } catch (_: IOException) {
            report(ScanDiagnostic(DiagnosticCode.ARTIFACT_READ_FAILED, path.toString(), "Could not read artifact"))
            null
        } catch (_: java.io.UncheckedIOException) {
            report(ScanDiagnostic(DiagnosticCode.ARTIFACT_READ_FAILED, path.toString(), "Could not read artifact"))
            null
        }
    }

    fun visit(artifact: ScannedArtifact, report: (ScanDiagnostic) -> Unit, onClass: (String, ByteArray) -> Unit) {
        val path = artifact.entry.path
        try {
            when (artifact.kind) {
                ArtifactKind.CLASS_DIRECTORY -> for (file in classFiles(path)) {
                    val name = relativeName(path, file)
                    if (name.startsWith("META-INF/versions/") || name.endsWith("module-info.class")) continue
                    readClass(artifact, name, report, { Files.newInputStream(file) }, onClass)
                }
                ArtifactKind.JAR -> JarFile(path.toFile(), false, ZipFile.OPEN_READ, Runtime.Version.parse(release.toString())).use { jar ->
                    val entries = jar.versionedStream().use { stream ->
                        stream.filter { !it.isDirectory }.sorted(compareBy { it.name }).toList()
                    }
                    for (entry in entries) {
                        val name = entry.name
                        if (name.endsWith(".jar", ignoreCase = true)) {
                            report(ScanDiagnostic(DiagnosticCode.NESTED_ARCHIVE_NOT_SCANNED, "$path!/${entry.realName}", "Nested archive is outside Phase 1 scope"))
                        }
                        if (!name.endsWith(".class") || name.startsWith("META-INF/versions/") || name.endsWith("module-info.class")) continue
                        readClass(artifact, entry.realName, report, { jar.getInputStream(entry) }, onClass)
                    }
                }
            }
        } catch (_: IOException) {
            report(ScanDiagnostic(DiagnosticCode.ARTIFACT_READ_FAILED, path.toString(), "Could not enumerate artifact"))
        } catch (_: java.io.UncheckedIOException) {
            report(ScanDiagnostic(DiagnosticCode.ARTIFACT_READ_FAILED, path.toString(), "Could not enumerate artifact"))
        }
    }

    /** Read one previously indexed physical class entry, including a selected multi-release entry. */
    fun read(entry: IndexedClass, report: (ScanDiagnostic) -> Unit): ByteArray? {
        val artifact = entry.artifact
        val location = if (artifact == null) entry.classEntry else "${artifact.entry.path}!/${entry.classEntry}"
        return try {
            val bytes = when {
                entry.jdkPath != null -> Files.newInputStream(entry.jdkPath).use { it.readNBytes(maxClassBytes + 1) }
                artifact?.kind == ArtifactKind.CLASS_DIRECTORY -> Files.newInputStream(artifact.entry.path.resolve(entry.classEntry))
                    .use { it.readNBytes(maxClassBytes + 1) }
                artifact?.kind == ArtifactKind.JAR -> ZipFile(artifact.entry.path.toFile()).use { zip ->
                    val classFile = zip.getEntry(entry.classEntry) ?: throw IOException("Class entry missing")
                    zip.getInputStream(classFile).use { it.readNBytes(maxClassBytes + 1) }
                }
                else -> throw IOException("Unknown class source")
            }
            if (bytes.size > maxClassBytes) {
                report(ScanDiagnostic(DiagnosticCode.CLASS_READ_FAILED, location, "Class file exceeds configured size limit"))
                null
            } else bytes
        } catch (_: IOException) {
            report(ScanDiagnostic(DiagnosticCode.CLASS_READ_FAILED, location, "Could not read traced class file"))
            null
        }
    }

    private fun readClass(artifact: ScannedArtifact, name: String, report: (ScanDiagnostic) -> Unit,
                          input: () -> InputStream, onClass: (String, ByteArray) -> Unit) {
        val location = "${artifact.entry.path}!/$name"
        val bytes = try {
            input().use { it.readNBytes(maxClassBytes + 1) }
        } catch (_: IOException) {
            report(ScanDiagnostic(DiagnosticCode.CLASS_READ_FAILED, location, "Could not read class file"))
            return
        }
        if (bytes.size > maxClassBytes) {
            report(ScanDiagnostic(DiagnosticCode.CLASS_READ_FAILED, location, "Class file exceeds configured size limit"))
        } else {
            onClass(name, bytes)
        }
    }

    /** Files.walk does not follow directory symlinks. Ignore symlinked class files as well. */
    private fun classFiles(root: Path): List<Path> = Files.walk(root).use { stream ->
        stream.filter { Files.isRegularFile(it, NOFOLLOW_LINKS) && it.fileName.toString().endsWith(".class") }
            .sorted(compareBy { relativeName(root, it) }).toList()
    }

    private fun directoryHash(root: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        // Length-prefix paths and payloads so the hash is independent of root and unambiguous.
        for (file in classFiles(root)) {
            val name = relativeName(root, file).toByteArray(Charsets.UTF_8)
            digest.update(ByteBuffer.allocate(4).putInt(name.size).array())
            digest.update(name)
            digest.update(ByteBuffer.allocate(8).putLong(Files.size(file)).array())
            Files.newInputStream(file).use { update(digest, it) }
        }
        return HexFormat.of().formatHex(digest.digest())
    }

    private fun update(digest: MessageDigest, input: InputStream) {
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            digest.update(buffer, 0, count)
        }
    }

    private fun relativeName(root: Path, file: Path): String = root.relativize(file).joinToString("/")
}
