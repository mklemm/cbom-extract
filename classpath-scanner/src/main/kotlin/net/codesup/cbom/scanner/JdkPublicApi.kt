package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.BytecodeAnalyzer
import java.lang.module.ModuleFinder
import java.net.URI
import java.nio.file.FileSystems
import java.nio.file.Files

internal object JdkPublicApi {
    private val cryptoNamespaces = listOf("java.security", "javax.crypto", "javax.net.ssl", "javax.xml.crypto")
    private val implementationNamespaces = listOf("sun.security", "com.sun.crypto.provider",
        "org.jcp.xml.dsig.internal", "com.sun.org.apache.xml.internal.security")

    fun index(analyzer: BytecodeAnalyzer, report: (ScanDiagnostic) -> Unit): List<IndexedClass> {
        val classes = mutableListOf<IndexedClass>()
        try {
            val jrt = FileSystems.getFileSystem(URI.create("jrt:/"))
            for (module in ModuleFinder.ofSystem().findAll().sortedBy { it.descriptor().name() }) {
                val descriptor = module.descriptor()
                val exported = descriptor.exports().filter { !it.isQualified }.mapTo(HashSet()) { it.source() }
                for (pkg in descriptor.packages().sorted()) {
                    val publicApi = pkg in exported && inNamespaces(pkg, cryptoNamespaces)
                    if (!inNamespaces(pkg, cryptoNamespaces) && !inNamespaces(pkg, implementationNamespaces)) continue
                    val path = jrt.getPath("/modules", descriptor.name(), pkg.replace('.', '/'))
                    val files = Files.list(path).use { stream -> stream.filter { it.toString().endsWith(".class") }.sorted().toList() }
                    for (file in files) {
                        try {
                            val info = analyzer.describe(Files.readAllBytes(file))
                            classes += IndexedClass(info, null, "jrt:$file",
                                if (publicApi) setOf("jdk-crypto") else emptySet(), jdkPath = file)
                        } catch (_: Exception) {
                            report(ScanDiagnostic(DiagnosticCode.JDK_TARGET_UNAVAILABLE, file.toString(), "Could not read JDK API class"))
                        }
                    }
                }
            }
        } catch (_: Exception) {
            report(ScanDiagnostic(DiagnosticCode.JDK_TARGET_UNAVAILABLE, "jrt:/", "Could not enumerate exported JDK crypto APIs"))
        }
        return classes
    }

    private fun inNamespaces(pkg: String, namespaces: List<String>) =
        namespaces.any { pkg == it || pkg.startsWith("$it.") }
}
