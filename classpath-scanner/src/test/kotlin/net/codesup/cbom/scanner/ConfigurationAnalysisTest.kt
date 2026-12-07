package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.*
import net.codesup.cbom.cache.*
import net.codesup.cbom.export.*
import net.codesup.cbom.model.*
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream
import kotlin.test.*

class ConfigurationAnalysisTest {
    private val boundary = AnalysisBoundary(trace = ImplementationTraceOptions(traceJdkBodies = false),
        interprocedural = InterproceduralOptions(enabled = true))
    private val identity = ComponentIdentity("example", "configuration-fixture", "1")
    private val inputs = ConfigurationInputs(true, mapOf("cbom.fixture.digest" to "SHA-512",
        "cbom.fixture.secret" to SECRET))

    @Test
    fun `resolve resource and explicit system properties as conditional metadata with origins`(@TempDir temp: Path) {
        val classes = fixture(temp)
        val result = scan(classes, inputs)
        fun argument(method: String) = argument(result, method)
        assertEquals(conditional("SHA-256"), argument("fromFile").evidence)
        assertEquals(conditional(256), argument(result, "computedKeySize", "init").evidence)
        assertEquals(conditional("SHA-384"), argument("relativeFile").evidence)
        assertEquals(conditional("SHA-256"), argument("classLoaderFile").evidence)
        assertEquals(conditional("SHA-256"), argument("systemResourceFile").evidence)
        assertEquals(conditional("SHA-384"), argument("fileDefault").evidence)
        assertEquals(conditional("SHA-384"), argument("systemDefault").evidence)
        assertEquals(conditional("SHA-512"), argument("systemExplicit").evidence)
        val file = origin(argument("fromFile"))
        assertEquals(ConfigurationSource.CLASSPATH_PROPERTIES, file.source)
        assertEquals("digest.name", file.key)
        val location = requireNotNull(file.resource)
        assertEquals("crypto.properties", location.resourceEntry)
        assertEquals(identity, location.component)
        assertEquals("CLASS_DIRECTORY", location.artifactKind)
        assertEquals("net/codesup/cbom/fixture/extension/config/relative.properties", origin(argument("relativeFile")).resource!!.resourceEntry)
        assertEquals(ConfigurationSource.PROPERTIES_DEFAULT, origin(argument("fileDefault")).source)
        assertEquals(ConfigurationSource.SYSTEM_PROPERTY_DEFAULT, origin(argument("systemDefault")).source)
        assertEquals(ConfigurationSource.PROVIDED_SYSTEM_PROPERTY, origin(argument("systemExplicit")).source)
        assertNull(origin(argument("systemExplicit")).resource)

        val contextual = result.contextualCalls.single { it.caller.name == "throughHelper" &&
            it.invoked.name == "getInstance" && it.arguments.first().evidence == conditional("SHA-512") }
        assertTrue(contextual.arguments.first().origins.any { it is ArgumentOrigin.ReturnedValue })
        assertNotNull(origin(contextual.arguments.first()).site)
        val finding = result.cryptoInventory.findings.single { it.occurrence.invocation.caller.name == "fromFile" &&
            it.occurrence.invocation.invoked.name == "getInstance" && it.occurrence.invocation.context == null }
        val evidence = assertIs<AlgorithmEvidence.Partial>(finding.procedure.algorithm)
        assertEquals(UnresolvedReason.CONFIGURATION_OVERRIDE_POSSIBLE, evidence.reason)
        assertEquals(setOf("SHA-256"), evidence.algorithms.map { it.name }.toSet())
        val disabled = scan(classes, ConfigurationInputs.DISABLED)
        assertEquals(ArgumentEvidence.Unknown, argument(disabled, "fromFile").evidence)
        assertEquals(ArgumentEvidence.Unknown, argument(disabled, "systemDefault").evidence)
    }

    @Test
    fun `reject ambiguous mutated or escaped configuration objects and unsafe paths`(@TempDir temp: Path) {
        val classes = fixture(temp)
        val outside = Files.writeString(temp.resolve("outside.properties"), "digest.name=SHA-512\n")
        try { Files.createSymbolicLink(classes.resolve("linked.properties"), outside) }
        catch (_: UnsupportedOperationException) { } catch (_: java.io.IOException) { }
        val key = "cbom.fixture.ambient"
        val previous = System.getProperty(key)
        val result = try {
            System.setProperty(key, "SHA-256")
            scan(classes, inputs)
        } finally {
            if (previous == null) System.clearProperty(key) else System.setProperty(key, previous)
        }
        for (name in listOf("mutated", "escaped", "consumedStream", "optionalLoad", "exceptionalLoad",
            "traversal", "symlinked", "ambientProperty", "nonClasspathClass")) {
            val calls = (result.occurrences.map { it.invocation } + result.contextualCalls)
                .filter { it.caller.name == name && it.invoked.name == "getInstance" }
            assertTrue(calls.isNotEmpty(), name)
            assertTrue(calls.all { it.arguments.single().evidence == ArgumentEvidence.Unknown }, name)
        }
    }

    @Test
    fun `resource snapshots are fresh and unapproved values never persist or export`(@TempDir temp: Path) {
        val classes = fixture(temp)
        val cache = PersistentAnalysisCache(temp.resolve("cache"))
        val scanner = ClasspathScanner(cache = cache)
        val first = scan(classes, inputs, scanner)
        assertEquals(ArgumentEvidence.NotDisclosed, argument(first, "secretFile").evidence)
        assertEquals(ArgumentEvidence.NotDisclosed, argument(first, "secretSystem").evidence)
        assertFalse(first.toString().contains(SECRET))
        val json = CycloneDxExporter().generate(CbomExportInput(identity, first.cryptoInventory,
            first.artifacts.map { it.provenance() }))
        assertFalse(json.contains(SECRET))
        assertTrue(json.contains("runtimeOverridePossible"))

        // Changing a resource (not hashed by the existing binary class directory index)
        // and a supplied property must not reuse stale resolution-dependent results.
        Files.writeString(classes.resolve("crypto.properties"), "digest.name=SHA-512\naes.bytes=16\nsecret=$SECRET\n")
        val second = scan(classes, ConfigurationInputs(true, mapOf("cbom.fixture.digest" to "SHA-256",
            "cbom.fixture.hash.bits" to "512")), scanner)
        assertEquals(conditional("SHA-512"), argument(second, "fromFile").evidence)
        assertEquals(conditional("SHA-256"), argument(second, "systemExplicit").evidence)
        assertEquals(conditional("SHA-512"), argument(second, "systemDefault").evidence)
        val stats = requireNotNull(second.cacheStatistics)
        assertEquals(1, stats.byKind.getValue(CacheKind.ARTIFACT_INDEX).hits)
        for (kind in CacheKind.entries.filterNot { it == CacheKind.ARTIFACT_INDEX }) {
            assertEquals(0, stats.byKind.getValue(kind).hits)
            assertEquals(0, stats.byKind.getValue(kind).writes)
        }
        Files.list(cache.entriesDirectory).use { entries ->
            entries.forEach { entry ->
                assertFalse(Files.readAllBytes(entry).toString(Charsets.UTF_8).contains(SECRET))
                assertTrue(entry.fileName.toString().startsWith("artifact_index-"))
            }
        }
    }

    @Test
    fun `resolve property resources from JARs and preserve physical entry location`(@TempDir temp: Path) {
        val classes = fixture(temp)
        val jar = temp.resolve("application.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { output ->
            Files.walk(classes).use { paths ->
                paths.filter(Files::isRegularFile).sorted().forEach { file ->
                    output.putNextEntry(JarEntry(classes.relativize(file).toString().replace('\\', '/')))
                    Files.copy(file, output)
                    output.closeEntry()
                }
            }
        }
        val result = scan(jar, inputs)
        assertEquals(conditional("SHA-256"), argument(result, "fromFile").evidence)
        val resource = requireNotNull(origin(argument(result, "fromFile")).resource)
        assertEquals("JAR", resource.artifactKind)
        assertEquals(jar.toString(), resource.location)
        assertEquals("crypto.properties", resource.resourceEntry)
    }

    private fun scan(path: Path, configuration: ConfigurationInputs, scanner: ClasspathScanner = ClasspathScanner()) =
        scanner.scan(Classpath(listOf(ClasspathEntry(path, identity, ClasspathRole.APPLICATION))), listOf(ApiTarget.JdkCrypto),
            analysisBoundary = boundary, configuration = configuration)

    private fun argument(result: ScanResult, method: String, invoked: String = "getInstance"): InvocationArgument =
        result.occurrences.single { it.invocation.caller.name == method && it.invocation.invoked.name == invoked }
            .invocation.arguments.single()

    private fun origin(argument: InvocationArgument) = argument.origins.filterIsInstance<ArgumentOrigin.ConfigurationRead>().single()
    private fun conditional(text: String) = ArgumentEvidence.Conditional(setOf(MetadataValue.Text(text)))
    private fun conditional(number: Int) = ArgumentEvidence.Conditional(setOf(MetadataValue.Integer(number)))

    private fun fixture(temp: Path): Path {
        val classes = Files.createDirectory(temp.resolve("classes"))
        val entry = "net/codesup/cbom/fixture/extension/config/ConfigurationFixture.class"
        val destination = classes.resolve(entry)
        Files.createDirectories(destination.parent)
        JarFile(System.getProperty("cbom.fixture.extension")).use { source ->
            source.getInputStream(source.getJarEntry(entry)).use { Files.copy(it, destination) }
        }
        Files.writeString(classes.resolve("crypto.properties"), "digest.name=SHA\\u002D256\naes.bytes=32\nsecret=$SECRET\n")
        Files.writeString(destination.parent.resolve("relative.properties"), "digest.name=SHA-384\n")
        return classes
    }

    private companion object { const val SECRET = "UNAPPROVED_CONFIGURATION_FIXTURE_VALUE" }
}
