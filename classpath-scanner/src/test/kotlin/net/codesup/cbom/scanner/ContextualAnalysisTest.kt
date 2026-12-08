package net.codesup.cbom.scanner

import com.fasterxml.jackson.databind.ObjectMapper
import net.codesup.cbom.analysis.*
import net.codesup.cbom.export.*
import net.codesup.cbom.model.*
import org.cyclonedx.Version
import org.cyclonedx.parsers.JsonParser
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream
import kotlin.test.*

/** Split the compiled fixtures into actual application and dependency JARs. */
class ContextualAnalysisTest {
    private val app = ComponentIdentity("example", "context-app", "1", "pkg:maven/example/context-app@1")
    private val dependency = ComponentIdentity("example", "context-helpers", "1")

    @Test
    fun `propagate arguments and return values across a non-crypto dependency without merging contexts`(@TempDir temp: Path) {
        val classpath = classpath(temp)
        val result = scan(classpath)
        val baseline = scan(classpath, options = InterproceduralOptions())
        assertEquals(baseline.occurrences, result.occurrences)
        assertEquals(baseline.implementationTrace, result.implementationTrace)
        assertTrue(baseline.contextualCalls.isEmpty())
        val contextual = findings(result, "independentDigests")
        val factories = contextual.filter { it.role == ProcedureRole.FACTORY }
        val operations = contextual.filter { it.role == ProcedureRole.OPERATION }.sortedBy { it.occurrence.invocation.instructionIndex }
        assertEquals(2, factories.size)
        assertEquals(1, factories.map { it.occurrence.physicalId }.distinct().size)
        assertEquals(2, factories.map { it.id }.distinct().size)
        assertEquals(setOf("SHA-256", "SHA-384"), factories.map(::algorithm).toSet())
        assertEquals(listOf("SHA-256", "SHA-384"), operations.map(::algorithm))
        val baselineFactory = baseline.cryptoInventory.findings.single {
            it.occurrence.invocation.caller.name == "digestFor"
        }
        assertEquals(AlgorithmEvidence.Unresolved(UnresolvedReason.UNKNOWN_ARGUMENT), baselineFactory.procedure.algorithm)
        for (factory in factories) {
            val call = factory.occurrence.invocation
            assertEquals(dependency, factory.occurrence.artifact.component)
            assertEquals("independentDigests", call.context!!.root.name)
            assertEquals(1, call.context!!.callSites.size)
            assertEquals(app, call.context!!.methodLocations.getValue(call.context!!.root).component)
            assertEquals(dependency, call.context!!.methodLocations.getValue(call.caller).component)
            val arg = call.arguments.single()
            assertTrue(arg.origins.filterIsInstance<ArgumentOrigin.Literal>().any { it.site?.site?.caller?.name == "independentDigests" })
            assertTrue(arg.origins.filterIsInstance<ArgumentOrigin.PassedArgument>().any { it.target.name == "digestFor" })
            assertTrue(arg.origins.filterIsInstance<ArgumentOrigin.CallerParameter>().any { it.caller.name == "digestFor" && it.name?.name == "algorithm" })
            val operation = operations.single { algorithm(it) == algorithm(factory) }
            assertEquals(setOf(factory.id), assertIs<AlgorithmSource.Receiver>(operation.procedure.algorithmSource).factoryFindingIds)
            assertEquals(factory.occurrence.invocation.producedObject, operation.correlation!!.receiver!!.candidates.single().identity)
        }
        val returned = findings(result, "returnedAlgorithm").single { it.role == ProcedureRole.FACTORY }
        assertEquals("SHA-512", algorithm(returned))
        val source = returned.occurrence.invocation.arguments.single()
        assertTrue(source.origins.filterIsInstance<ArgumentOrigin.ReturnedValue>().any { it.target.name == "algorithmName" })
        assertTrue(source.origins.filterIsInstance<ArgumentOrigin.ReturnedValue>().any {
            it.targetContext?.methodLocations?.get(it.target)?.component == dependency
        })
        assertTrue(source.origins.filterIsInstance<ArgumentOrigin.Literal>().any { it.site?.site?.caller?.name == "algorithmName" })
    }

    @Test
    fun `correlate returned objects alias helpers and receiver mutations across JARs with precise source links`(@TempDir temp: Path) {
        val result = scan(classpath(temp))
        val findings = findings(result, "generatorFlow")
        val factories = findings.filter { it.role == ProcedureRole.FACTORY }
        val operations = findings.filter { it.role == ProcedureRole.OPERATION }.sortedBy { it.occurrence.invocation.instructionIndex }
        assertEquals(2, factories.size)
        assertEquals(2, factories.map { it.occurrence.invocation.producedObject }.distinct().size)
        assertEquals(3, operations.size)
        assertEquals(listOf(3072, 2048, 4096), operations.map { operation ->
            assertEquals("RSA", algorithm(operation))
            val correlation = requireNotNull(operation.correlation)
            val receiver = correlation.receiver!!.candidates.single()
            assertFalse(receiver.invalidated)
            val link = correlation.effectiveParameters.single { it.parameter.role == ParameterRole.KEY_SIZE }
            val configuration = findings.single { it.id == link.sourceFindingId }
            assertEquals("configure", configuration.occurrence.invocation.caller.name)
            assertEquals(dependency, configuration.occurrence.artifact.component)
            assertEquals(configuration.id, receiver.configuration.getValue("initialization").calls.single().findingId)
            assertEquals("configure", receiver.configuration.getValue("initialization").calls.single().site!!.site.caller.name)
            assertEquals(setOf(factories.single { it.occurrence.invocation.producedObject == receiver.identity }.id),
                assertIs<AlgorithmSource.Receiver>(operation.procedure.algorithmSource).factoryFindingIds)
            assertTrue(link.parameter.sourceArgument!!.origins.filterIsInstance<ArgumentOrigin.PassedArgument>().any { it.target.name == "configure" })
            val value = assertIs<MetadataValue.Integer>(assertIs<ArgumentEvidence.Known>(link.parameter.evidence).value).value
            if (value == 3072) assertTrue(link.parameter.sourceArgument!!.origins.filterIsInstance<ArgumentOrigin.ReturnedValue>()
                .any { it.target.name == "doubleSize" })
            value
        })
        assertEquals(operations[0].correlation!!.receiver!!.candidates.single().identity,
            operations[2].correlation!!.receiver!!.candidates.single().identity)
        assertNotEquals(operations[0].correlation!!.receiver!!.candidates.single().identity,
            operations[1].correlation!!.receiver!!.candidates.single().identity)

        val spec = findings(result, "contextualSpec")
        val operation = spec.single { it.role == ProcedureRole.OPERATION }
        assertEquals("AES-GCM", algorithm(operation))
        val tag = operation.correlation!!.effectiveParameters.single { it.parameter.role == ParameterRole.TAG_SIZE }
        assertEquals(ArgumentEvidence.Known(MetadataValue.Integer(128)), tag.parameter.evidence)
        assertEquals("parameterSpec", spec.single { it.id == tag.sourceFindingId }.occurrence.invocation.caller.name)
        assertEquals("configureCipher", spec.single { it.id == tag.viaFindingIds.single() }.occurrence.invocation.caller.name)
    }

    @Test
    fun `preserve alternatives unknown inputs redaction escaping exceptional repeated and recursive state`(@TempDir temp: Path) {
        val result = scan(classpath(temp))
        fun op(root: String) = findings(result, root).single { it.role == ProcedureRole.OPERATION }
        val alternative = assertIs<AlgorithmEvidence.Alternatives>(op("contextualAlternative").procedure.algorithm)
        assertEquals(setOf("SHA-256", "SHA-384"), alternative.algorithms.map { it.name }.toSet())
        val external = findings(result, "contextualExternal").single { it.role == ProcedureRole.FACTORY }
        assertEquals(ArgumentEvidence.Unknown, external.occurrence.invocation.arguments.single().evidence)
        assertIs<AlgorithmEvidence.Unresolved>(op("contextualExternal").procedure.algorithm)
        val redacted = findings(result, "contextualRedacted").single { it.role == ProcedureRole.FACTORY }
        assertEquals(ArgumentEvidence.NotDisclosed, redacted.occurrence.invocation.arguments.single().evidence)
        assertFalse(result.contextualCalls.toString().contains("UNAPPROVED_CONTEXTUAL_FIXTURE_VALUE"))
        for (root in listOf("contextualEscape", "contextualException")) {
            val operation = op(root)
            assertTrue(operation.correlation!!.receiver!!.candidates.single().invalidated, root)
            assertIs<AlgorithmEvidence.Partial>(operation.procedure.algorithm)
            assertTrue(operation.correlation!!.effectiveParameters.isEmpty())
        }
        val loop = op("contextualLoop")
        assertTrue(loop.correlation!!.receiver!!.candidates.single().repeated)
        assertIs<AlgorithmEvidence.Partial>(loop.procedure.algorithm)
        assertIs<AlgorithmEvidence.Partial>(op("contextualRecursion").procedure.algorithm)
        assertTrue(result.diagnostics.any { it.code == DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE && it.message.contains("Recursive") })
        val opaque = findings(result, "contextualOpaqueDispatch").single { it.role == ProcedureRole.FACTORY }
        assertEquals(ArgumentEvidence.Unknown, opaque.occurrence.invocation.arguments.single().evidence)
        val unknownEffect = op("contextualUnknownDispatch")
        assertTrue(unknownEffect.correlation!!.receiver!!.candidates.single().invalidated)
        assertIs<AlgorithmEvidence.Partial>(unknownEffect.procedure.algorithm)
        val optional = op("contextualOptionalConfiguration")
        assertTrue(optional.correlation!!.receiver!!.candidates.single().configuration.getValue("initialization").mayBeAbsent)
        assertTrue(optional.correlation!!.effectiveParameters.isEmpty())
    }

    @Test
    fun `support exact final instance methods and wide JVM argument slots`(@TempDir temp: Path) {
        val result = scan(classpath(temp))
        val instance = findings(result, "contextualFinalInstance").single { it.role == ProcedureRole.FACTORY }
        assertEquals("SHA-256", algorithm(instance))
        assertTrue(instance.occurrence.invocation.arguments.single().origins.filterIsInstance<ArgumentOrigin.ReturnedValue>()
            .any { it.target.name == "instanceAlgorithm" })
        val wide = findings(result, "contextualWideArgument").single { it.role == ProcedureRole.OPERATION }
        assertEquals("RSA", algorithm(wide))
        assertEquals(ArgumentEvidence.Known(MetadataValue.Integer(3072)),
            wide.correlation!!.effectiveParameters.single { it.parameter.role == ParameterRole.KEY_SIZE }.parameter.evidence)
    }

    @Test
    fun `only trace rooted implementation contexts and preserve each specific client root`(@TempDir temp: Path) {
        val classpath = classpath(temp)
        val helperJar = classpath.entries.single { it.component == dependency }.path
        val result = scan(classpath, listOf(ApiTarget.JdkCrypto, ApiTarget.Jar(helperJar)))
        assertTrue(result.occurrences.none { it.artifact.entry.component == dependency })
        val factories = findings(result, "independentDigests").filter { it.role == ProcedureRole.FACTORY }
        assertEquals(2, factories.size)
        assertTrue(factories.all { it.occurrence.origin == OccurrenceOrigin.REACHED_IMPLEMENTATION })
        assertEquals(setOf("SHA-256", "SHA-384"), factories.map(::algorithm).toSet())
        assertEquals(2, factories.map { it.occurrence.clientEntryPointIds.single() }.distinct().size)
        val physicalRoots = (result.cryptoInventory.findings.map { it.occurrence } + result.cryptoInventory.unclassified.map { it.occurrence })
            .filter { it.invocation.context == null && it.origin == OccurrenceOrigin.CLIENT_REFERENCE }.associateBy { it.id }
        for (factory in factories) {
            val root = physicalRoots.getValue(factory.occurrence.clientEntryPointIds.single())
            assertEquals("independentDigests", root.invocation.caller.name)
            assertEquals("digestFor", root.invocation.invoked.name)
            assertEquals(root.invocation.instructionIndex, factory.occurrence.invocation.context!!.callSites.single().instructionIndex)
        }
        assertTrue(result.cryptoInventory.findings.none { it.occurrence.invocation.caller.name == "unusedContextualCapability" })
        assertEquals(listOf("SHA-256", "SHA-384"), findings(result, "independentDigests")
            .filter { it.role == ProcedureRole.OPERATION }.sortedBy { it.occurrence.invocation.instructionIndex }.map(::algorithm))
    }

    @Test
    fun `budgets retain baseline and contextual CBOM is schema-valid deterministic and rooted`(@TempDir temp: Path) {
        val classpath = classpath(temp)
        val limited = scan(classpath, options = InterproceduralOptions(enabled = true, maxDepth = 1, maxMethodAnalyses = 4,
            maxIndexedCalls = 100))
        assertTrue(limited.diagnostics.any { it.code == DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE })
        val baseline = scan(classpath, options = InterproceduralOptions())
        assertEquals(baseline.occurrences, limited.occurrences)
        assertEquals(baseline.cryptoInventory.findings.map { it.id }.toSet(),
            limited.cryptoInventory.findings.filter { it.occurrence.invocation.context == null }.map { it.id }.toSet())
        val result = scan(classpath)
        val serialNumber = UUID.randomUUID()
        fun export(scan: ScanResult) = CycloneDxExporter().generate(CbomExportInput(app, scan.cryptoInventory,
            scan.artifacts.map { it.provenance() }, diagnostics = scan.diagnostics.map { ExportDiagnostic(it.code.name, it.location, it.message) },
            serialNumber = serialNumber))
        val json = export(result)
        assertTrue(JsonParser().validate(json, Version.VERSION_17).isEmpty())
        assertFalse(json.contains("UNAPPROVED_CONTEXTUAL_FIXTURE_VALUE"))
        val mapper = ObjectMapper()
        val document = mapper.readTree(json)
        assertEquals("2", document.path("properties").single { it.path("name").asText() == CbomProperties.EVIDENCE_VERSION }.path("value").asText())
        val records = document.path("properties").filter { it.path("name").asText() == CbomProperties.FINDING }
            .map { mapper.readTree(it.path("value").asText()) }.associateBy { it.path("id").asText() }
        val operation = findings(result, "generatorFlow").first { it.role == ProcedureRole.OPERATION }
        val record = records.getValue(operation.id)
        assertEquals(operation.occurrence.physicalId, record.at("/occurrence/physicalId").asText())
        assertEquals("generatorFlow", record.at("/occurrence/invocation/context/root/name").asText())
        val source = record.at("/correlation/receiver/candidates/0/configuration/initialization/calls/0")
        assertEquals("configure", source.at("/site/site/caller/name").asText())
        assertTrue(source.path("findingId").asText() in records)
        assertEquals(json, export(scan(classpath)))
        // Binary content, not the checkout path, determines contextual occurrence identity.
        val moved = Files.createDirectory(temp.resolve("relocated"))
        val relocated = classpath.copy(entries = classpath.entries.map { entry ->
            val target = moved.resolve(entry.path.fileName)
            Files.copy(entry.path, target)
            entry.copy(path = target)
        })
        val relocatedResult = scan(relocated)
        assertEquals(result.cryptoInventory.findings.map { it.id }.toSet(),
            relocatedResult.cryptoInventory.findings.map { it.id }.toSet())
    }

    private fun algorithm(finding: CryptoFinding): String = assertIs<AlgorithmEvidence.Known>(finding.procedure.algorithm).algorithm.name
    private fun findings(result: ScanResult, root: String) = result.cryptoInventory.findings.filter {
        it.occurrence.invocation.context?.root?.name == root
    }
    private fun scan(classpath: Classpath, targets: List<ApiTarget> = listOf(ApiTarget.JdkCrypto),
                     options: InterproceduralOptions = InterproceduralOptions(enabled = true)) =
        ClasspathScanner().scan(classpath, targets, analysisBoundary = AnalysisBoundary(
            trace = ImplementationTraceOptions(traceJdkBodies = false), interprocedural = options))

    private fun classpath(temp: Path): Classpath {
        val appJar = temp.resolve("app.jar")
        val helperJar = temp.resolve("helpers.jar")
        val fixture = Path.of(System.getProperty("cbom.fixture.extension"))
        JarFile(fixture.toFile()).use { input ->
            fun writeJar(output: Path, prefix: String) {
                JarOutputStream(Files.newOutputStream(output)).use { jar ->
                    val entries = input.entries().asSequence().filter {
                        it.name.startsWith("net/codesup/cbom/fixture/extension/context/$prefix") && it.name.endsWith(".class")
                    }.toList()
                    assertTrue(entries.isNotEmpty())
                    for (entry in entries) {
                        jar.putNextEntry(JarEntry(entry.name).apply { time = 0 })
                        input.getInputStream(entry).use { it.copyTo(jar) }
                        jar.closeEntry()
                    }
                }
            }
            writeJar(appJar, "ContextualClients")
            writeJar(helperJar, "ContextualHelpers")
        }
        return Classpath(listOf(ClasspathEntry(appJar, app, ClasspathRole.APPLICATION),
            ClasspathEntry(helperJar, dependency, ClasspathRole.RUNTIME_DEPENDENCY)))
    }
}
