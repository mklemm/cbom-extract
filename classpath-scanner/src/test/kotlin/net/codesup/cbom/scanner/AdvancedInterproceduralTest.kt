package net.codesup.cbom.scanner

import com.fasterxml.jackson.databind.ObjectMapper
import net.codesup.cbom.analysis.*
import net.codesup.cbom.cache.CacheKind
import net.codesup.cbom.cache.PersistentAnalysisCache
import net.codesup.cbom.export.*
import net.codesup.cbom.model.*
import org.cyclonedx.Version
import org.cyclonedx.parsers.JsonParser
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.*

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class AdvancedInterproceduralTest {
    companion object {
        @TempDir @JvmField var fixtureDirectory: Path? = null
    }
    private val temp get() = requireNotNull(fixtureDirectory)
    private val application = ComponentIdentity("example", "phase10-app", "1", "pkg:maven/example/phase10-app@1")
    private val library = ComponentIdentity("example", "phase10-helpers", "1")
    private val owner = "fixture/phase10/AdvancedClients"
    private fun entry(name: String) = MethodSignature(owner, name, "()V")
    private val classpath by lazy {
        val helperJar = compile("AdvancedHelpers", null)
        val appJar = compile("AdvancedClients", helperJar)
        Classpath(listOf(ClasspathEntry(appJar, application, ClasspathRole.APPLICATION),
            ClasspathEntry(helperJar, library, ClasspathRole.RUNTIME_DEPENDENCY)))
    }
    private val result by lazy { scan() }

    @Test
    fun `dispatch public interface and inherited methods only from allocation-proven types`() {
        val expected = mapOf("allocatedSingle" to "SHA-256", "allocatedReturn" to "SHA-256", "inheritedDispatch" to "SHA-512",
            "defaultDispatch" to "SHA-224", "explicitSuper" to "SHA-512")
        for ((root, algorithm) in expected) {
            val factory = factory(root)
            assertEquals(algorithm, name(factory), root)
            val dispatches = dispatches(factory)
            assertTrue(dispatches.isNotEmpty(), root)
            assertTrue(dispatches.all { !it.hasUnknownAlternative && it.candidateTargets == setOf(it.selected) }, root)
            assertTrue(factory.occurrence.invocation.analysisContexts().any { context ->
                context.methodLocations[context.root]?.component == application && dispatches.any { context.methodLocations[it.selected]?.component == library }
            }, root)
        }
        val inherited = dispatches(factory("inheritedDispatch")).single()
        assertEquals(2, inherited.receiverTypes.size)
        assertEquals(2, inherited.allocations.size)
        assertTrue(inherited.allocations.all { it.location?.component == application })
        assertTrue(inherited.selected.owner.endsWith("\$Base"))
        val returned = dispatches(factory("allocatedReturn")).single().allocations.single()
        assertEquals("returnedSource", returned.site.caller.name)
        assertEquals(library, returned.location?.component)
        assertTrue(dispatches(factory("defaultDispatch")).single().selected.owner.endsWith("\$DefaultSource"))
        val superCall = factory("explicitSuper").occurrence.invocation.arguments.single()
        assertTrue(superCall.origins.filterIsInstance<ArgumentOrigin.ReturnedValue>().any { it.target.owner.endsWith("\$Base") })
        // A single implementation on the classpath does not prove a caller-provided receiver.
        assertIs<AlgorithmEvidence.Unresolved>(factory("unknownOnly").procedure.algorithm)
        assertTrue(dispatches(factory("unknownOnly")).isEmpty())
    }

    @Test
    fun `merge complete alternatives and retain approved partial returns with dispatch provenance`() {
        val factory = factory("allocatedAlternatives")
        assertEquals(setOf("SHA-256", "SHA-384"), assertIs<AlgorithmEvidence.Alternatives>(factory.procedure.algorithm).algorithms.map { it.name }.toSet())
        val alternatives = dispatches(factory)
        assertEquals(2, alternatives.size)
        assertTrue(alternatives.all { it.candidateTargets.size == 2 && !it.hasUnknownAlternative })
        assertEquals(2, alternatives.map { it.selected }.toSet().size)
        for (root in listOf("unknownAlternative", "unknownComputed")) {
            val partial = factory(root)
            assertEquals(ArgumentEvidence.Partial(setOf(MetadataValue.Text("SHA-256"))), partial.occurrence.invocation.arguments.single().evidence)
            val evidence = assertIs<AlgorithmEvidence.Partial>(partial.procedure.algorithm)
            assertEquals(UnresolvedReason.UNCERTAIN_DISPATCH, evidence.reason)
            assertEquals(setOf("SHA-256"), evidence.algorithms.map { it.name }.toSet())
            assertTrue(dispatches(partial).single().hasUnknownAlternative)
        }
        assertEquals(ArgumentEvidence.NotDisclosed, factory("partialPrivateValue").occurrence.invocation.arguments.single().evidence)
        assertFalse(result.contextualCalls.toString().contains("PRIVATE_UNAPPROVED_PHASE10"))
    }

    @Test
    fun `join receiver effects across alternative bodies and keep opaque mutations explicit`() {
        val single = operation("stateSingle")
        assertEquals("AES", name(single))
        val parameter = single.correlation!!.effectiveParameters.single { it.parameter.role == ParameterRole.KEY_SIZE }
        assertEquals(ArgumentEvidence.Known(MetadataValue.Integer(192)), parameter.parameter.evidence)
        val configuration = findings("stateSingle").single { it.id == parameter.sourceFindingId }
        assertTrue(configuration.occurrence.invocation.context!!.dispatches.single().selected.owner.endsWith("\$ConfigureRequested"))
        assertEquals(library, configuration.occurrence.artifact.component)

        val choice = operation("stateAlternatives")
        assertEquals("AES", name(choice))
        val slot = choice.correlation!!.receiver!!.candidates.single().configuration.getValue("initialization")
        assertEquals(2, slot.calls.size)
        assertFalse(slot.mayBeAbsent)
        assertTrue(choice.correlation!!.effectiveParameters.isEmpty())
        val configs = findings("stateAlternatives").filter { it.occurrence.invocation.caller.name == "configure" }
        assertEquals(setOf(192, 256), configs.map { (it.procedure.parameters.single().evidence as ArgumentEvidence.Known).value }
            .filterIsInstance<MetadataValue.Integer>().map { it.value }.toSet())
        assertTrue(configs.all { it.occurrence.invocation.context!!.dispatches.single().candidateTargets.size == 2 })
        val optional = operation("stateOptional")
        assertTrue(optional.correlation!!.receiver!!.candidates.single().configuration.getValue("initialization").mayBeAbsent)
        assertTrue(optional.correlation!!.effectiveParameters.isEmpty())
        val unknown = operation("stateUnknown")
        assertTrue(unknown.correlation!!.receiver!!.candidates.single().invalidated)
        assertIs<AlgorithmEvidence.Partial>(unknown.procedure.algorithm)
        assertTrue(unknown.correlation!!.effectiveParameters.isEmpty())
    }

    @Test
    fun `keep distinct conditional factory contexts and join returned receiver identities`() {
        val alternatives = findings("factoryAlternatives").filter { it.role == ProcedureRole.FACTORY }
        assertEquals(2, alternatives.size)
        assertEquals(2, alternatives.map { it.occurrence.invocation.producedObject }.distinct().size)
        assertEquals(setOf("SHA-256", "SHA-384"), alternatives.flatMap { finding ->
            val evidence = assertIs<AlgorithmEvidence.Partial>(finding.procedure.algorithm)
            assertEquals(UnresolvedReason.UNCERTAIN_DISPATCH, evidence.reason)
            evidence.algorithms.map { it.name }
        }.toSet())
        val op = operation("factoryAlternatives")
        assertEquals(setOf("SHA-256", "SHA-384"), assertIs<AlgorithmEvidence.Alternatives>(op.procedure.algorithm).algorithms.map { it.name }.toSet())
        assertEquals(alternatives.map { it.id }.toSet(), assertIs<AlgorithmSource.Receiver>(op.procedure.algorithmSource).factoryFindingIds)
        val partial = operation("factoryPartial")
        assertEquals(setOf("SHA-256"), assertIs<AlgorithmEvidence.Partial>(partial.procedure.algorithm).algorithms.map { it.name }.toSet())
        assertTrue(partial.correlation!!.receiver!!.hasUnknownAlternative)
        assertTrue(findings("factoryPartial").none { it.occurrence.invocation.caller.owner.endsWith("\$UnusedFactory") })
    }

    @Test
    fun `summarize small terminating recursion and mutual recursion from proven integer branches`() {
        val recursive = findings("shortRecursion").single { it.role == ProcedureRole.FACTORY }
        assertEquals("SHA-256", name(recursive))
        assertEquals(3, recursive.occurrence.invocation.context!!.callSites.size)
        assertEquals("SHA-256", name(operation("shortRecursion")))
        val configuration = operation("recursiveState").correlation!!.effectiveParameters.single { it.parameter.role == ParameterRole.KEY_SIZE }
        assertEquals(ArgumentEvidence.Known(MetadataValue.Integer(256)), configuration.parameter.evidence)
        val config = findings("recursiveState").single { it.id == configuration.sourceFindingId }
        assertEquals(3, config.occurrence.invocation.context!!.callSites.size)
        assertEquals("SHA-384", name(factory("mutualRecursion")))
        assertTrue(factory("mutualRecursion").occurrence.invocation.arguments.single().origins.filterIsInstance<ArgumentOrigin.ReturnedValue>()
            .any { it.target.name == "odd" })
        assertTrue(findings("selectedBranches").filter { it.role == ProcedureRole.FACTORY }.all { name(it) == "SHA-384" })
        assertIs<AlgorithmEvidence.Partial>(operation("unknownRecursion").procedure.algorithm)
        assertTrue(result.diagnostics.any { it.code == DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE && it.message.contains("Recursive") })
    }

    @Test
    fun `do not prune branches based on configuration candidates or incomplete dispatch`() {
        val configured = scan(InterproceduralOptions(enabled = true, entryPoints = setOf(entry("conditionalBranch"))),
            configuration = ConfigurationInputs(enabled = true, systemProperties = mapOf("cbom.phase10.mode" to "0")))
        val evidence = assertIs<AlgorithmEvidence.Alternatives>(factory("conditionalBranch", configured).procedure.algorithm)
        assertEquals(setOf("SHA-256", "SHA-384"), evidence.algorithms.map { it.name }.toSet())
        val partial = assertIs<AlgorithmEvidence.Alternatives>(factory("partialBranch").procedure.algorithm)
        assertEquals(setOf("SHA-256", "SHA-384"), partial.algorithms.map { it.name }.toSet())
    }

    @Test
    fun `select declared entrypoints explicitly without suppressing referenced-only baseline`() {
        val selected = scan(InterproceduralOptions(enabled = true, entryPoints = setOf(entry("declaredRoot"))))
        val baseline = scan(InterproceduralOptions())
        assertEquals(baseline.occurrences, selected.occurrences)
        assertEquals(baseline.implementationTrace, selected.implementationTrace)
        assertTrue(selected.contextualCalls.isNotEmpty())
        assertTrue(selected.contextualCalls.all { it.context!!.root == entry("declaredRoot") && it.context!!.rootKind == ContextRootKind.DECLARED_ENTRYPOINT })
        assertEquals("SHA-256", name(factory("declaredRoot", selected)))
        assertTrue(selected.cryptoInventory.findings.any { it.occurrence.invocation.context == null && it.occurrence.invocation.caller.name == "notAnEntrypoint" })
        val absent = scan(InterproceduralOptions(enabled = true, entryPoints = setOf(entry("missing"))))
        assertTrue(absent.contextualCalls.isEmpty())
        assertTrue(absent.diagnostics.any { it.message.contains("Declared entrypoint") })
        assertEquals(baseline.occurrences, absent.occurrences)
        assertEquals(entry("declaredRoot"), parseEntrypoint("fixture.phase10.AdvancedClients#declaredRoot()V"))
    }

    @Test
    fun `dispatch and recursion limits preserve unknown outcomes and baseline evidence`() {
        val bounded = scan(InterproceduralOptions(enabled = true, maxRecursiveVisits = 1, maxDispatchTargets = 1,
            entryPoints = setOf(entry("shortRecursion"), MethodSignature(owner, "allocatedAlternatives", "(Z)V"))))
        assertEquals(result.occurrences, bounded.occurrences)
        assertIs<AlgorithmEvidence.Partial>(factory("allocatedAlternatives", bounded).procedure.algorithm)
        assertIs<AlgorithmEvidence.Unresolved>(operation("shortRecursion", bounded).procedure.algorithm)
        assertTrue(bounded.diagnostics.any { it.message.contains("target limit") })
        assertTrue(bounded.diagnostics.any { it.message.contains("Recursive") })
    }

    @Test
    fun `virtual contextual analysis cannot introduce unrooted API implementation evidence`() {
        val lib = classpath.entries.single { it.component == library }.path
        val targets = listOf(ApiTarget.JdkCrypto, ApiTarget.Jar(lib))
        val selected = scan(InterproceduralOptions(enabled = true, entryPoints = setOf(entry("allocatedSingle"))), targets = targets)
        assertTrue(selected.occurrences.none { it.artifact.entry.component == library })
        assertTrue(selected.cryptoInventory.findings.none { it.occurrence.invocation.caller.name == "unusedCapability" ||
            it.occurrence.invocation.caller.owner.endsWith("\$UnusedFactory") })
        assertTrue(selected.cryptoInventory.findings.filter { it.occurrence.origin == OccurrenceOrigin.REACHED_IMPLEMENTATION }
            .all { it.occurrence.clientEntryPointIds.isNotEmpty() })
        assertIs<AlgorithmEvidence.Unresolved>(factory("allocatedSingle", selected).procedure.algorithm)
    }

    @Test
    fun `export and cache complete advanced contexts including nested dispatch provenance`() {
        val store = PersistentAnalysisCache(temp.resolve("advanced-cache"))
        val scanner = ClasspathScanner(cache = store)
        val options = InterproceduralOptions(enabled = true, entryPoints = setOf(entry("allocatedSingle"), entry("allocatedReturn"),
            MethodSignature(owner, "unknownAlternative", "(ZLfixture/phase10/AdvancedHelpers\$Source;)V")))
        val cold = scan(options, scanner = scanner)
        val hot = scan(options, scanner = scanner)
        assertTrue(hot.cacheStatistics!!.byKind.getValue(CacheKind.CONTEXTUAL_ANALYSIS).hits > 0,
            "Cold: ${cold.cacheStatistics}; hot: ${hot.cacheStatistics}; diagnostics: ${cold.diagnostics}")
        assertEquals(cold.cryptoInventory, hot.cryptoInventory)
        val changed = scan(options.copy(maxRecursiveVisits = 3), scanner = scanner)
        assertEquals(0, changed.cacheStatistics!!.byKind.getValue(CacheKind.CONTEXTUAL_ANALYSIS).hits)
        val serialNumber = UUID.randomUUID()
        fun export(value: ScanResult) = CycloneDxExporter().generate(CbomExportInput(application, value.cryptoInventory,
            value.artifacts.map { it.provenance() }, diagnostics = value.diagnostics.map { ExportDiagnostic(it.code.name, it.location, it.message) },
            serialNumber = serialNumber))
        val json = export(cold)
        assertTrue(JsonParser().validate(json, Version.VERSION_17).isEmpty())
        assertEquals(json, export(hot))
        val document = ObjectMapper().readTree(json)
        assertEquals("5", document.path("properties").single { it.path("name").asText() == CbomProperties.EVIDENCE_VERSION }.path("value").asText())
        assertTrue(json.contains("UNCERTAIN_DISPATCH"))
        assertTrue(json.contains("DECLARED_ENTRYPOINT"))
        assertFalse(json.contains("PRIVATE_UNAPPROVED_PHASE10"))
    }

    private fun dispatches(finding: CryptoFinding) = finding.occurrence.invocation.analysisContexts().flatMap { it.dispatches }.distinct()
    private fun name(finding: CryptoFinding) = assertIs<AlgorithmEvidence.Known>(finding.procedure.algorithm).algorithm.name
    private fun findings(root: String, scan: ScanResult = result) = scan.cryptoInventory.findings.filter { it.occurrence.invocation.context?.root?.name == root }
    private fun factory(root: String, scan: ScanResult = result) = findings(root, scan).single { it.role == ProcedureRole.FACTORY }
    private fun operation(root: String, scan: ScanResult = result) = findings(root, scan).single { it.role == ProcedureRole.OPERATION }
    private fun scan(options: InterproceduralOptions = InterproceduralOptions(enabled = true),
        scanner: ClasspathScanner = ClasspathScanner(), targets: List<ApiTarget> = listOf(ApiTarget.JdkCrypto),
        configuration: ConfigurationInputs = ConfigurationInputs.DISABLED) = scanner.scan(classpath, targets,
        analysisBoundary = AnalysisBoundary(trace = ImplementationTraceOptions(traceJdkBodies = false), interprocedural = options), configuration = configuration)

    private fun compile(name: String, dependency: Path?): Path {
        val source = temp.resolve("$name.java")
        javaClass.getResourceAsStream("/phase10/$name.java")!!.use { Files.copy(it, source) }
        val classes = Files.createDirectories(temp.resolve("$name-classes"))
        val args = mutableListOf("--release", "8", "-g", "-parameters", "-d", classes.toString())
        if (dependency != null) args += listOf("-classpath", dependency.toString())
        args += source.toString()
        assertEquals(0, requireNotNull(ToolProvider.getSystemJavaCompiler()).run(null, null, null, *args.toTypedArray()))
        val jar = temp.resolve("$name.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { output ->
            Files.walk(classes).use { paths -> paths.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                output.putNextEntry(JarEntry(classes.relativize(file).toString().replace('\\', '/')).apply { time = 0 })
                Files.copy(file, output); output.closeEntry()
            } }
        }
        return jar
    }
}
