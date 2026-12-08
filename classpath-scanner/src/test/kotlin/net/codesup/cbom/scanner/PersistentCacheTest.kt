package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.*
import net.codesup.cbom.bytecode.AsmBytecodeAnalyzer
import net.codesup.cbom.cache.*
import net.codesup.cbom.export.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*
import org.junit.jupiter.api.io.TempDir
import org.objectweb.asm.*
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream
import kotlin.test.*

class PersistentCacheTest {
    private val app = ComponentIdentity("example", "cache-app", "1")
    private val helper = ComponentIdentity("example", "cache-helper", "1")
    private val boundary = AnalysisBoundary(trace = ImplementationTraceOptions(traceJdkBodies = false),
        interprocedural = InterproceduralOptions(enabled = true))
    private val jdk = listOf(ApiTarget.JdkCrypto)
    private val secret = "UNAPPROVED_CACHE_FIXTURE_VALUE"

    @Test
    fun `persistent hits preserve baseline trace contextual provenance and exact export`(@TempDir temp: Path) {
        val cp = classpath(temp)
        val targets = jdk + ApiTarget.Jar(cp.entries[1].path)
        val root = temp.resolve("cache")
        val store = PersistentAnalysisCache(root)
        val fresh = ClasspathScanner().scan(cp, targets, analysisBoundary = boundary)
        assertTrue(fresh.diagnostics.isEmpty(), fresh.diagnostics.toString())
        assertTrue(fresh.contextualCalls.isNotEmpty())
        assertTrue(fresh.implementationTrace.publicApiCalls.isNotEmpty())
        assertTrue(fresh.contextualCalls.any { call -> call.arguments.any { it.evidence == ArgumentEvidence.NotDisclosed } })
        val cold = ClasspathScanner(cache = store).scan(cp, targets, analysisBoundary = boundary)
        assertEquals(fresh, cold.semantic())
        for (kind in CacheKind.entries) assertTrue(cold.counts(kind).writes > 0, "$kind: ${cold.cacheStatistics}")

        // Recreate both the scanner and the store to demonstrate on-disk reuse.
        val hot = ClasspathScanner(cache = PersistentAnalysisCache(root)).scan(cp, targets, analysisBoundary = boundary)
        assertEquals(fresh, hot.semantic())
        val serialNumber = UUID.randomUUID()
        assertEquals(export(fresh, serialNumber), export(hot, serialNumber))
        for (kind in CacheKind.entries) assertTrue(hot.counts(kind).hits > 0, "$kind: ${hot.cacheStatistics}")
        assertEquals(0, hot.cacheStatistics!!.writes)
        for (file in files(store)) {
            assertFalse(Files.readAllBytes(file).toString(Charsets.UTF_8).contains(secret), file.toString())
        }
    }

    @Test
    fun `reuse unchanged production like JDK and Bouncy Castle scans`(@TempDir temp: Path) {
        val cp = Classpath.of(System.getProperty("cbom.fixture.runtime").split(File.pathSeparator).map(Path::of))
        val store = PersistentAnalysisCache(temp.resolve("cache"))
        val scanner = ClasspathScanner(cache = store)
        val cold = scanner.scan(cp)
        assertTrue(cold.occurrences.any { "bouncy-castle" in it.invocation.match.targets })
        val hot = scanner.scan(cp)
        assertEquals(cold.semantic(), hot.semantic())
        assertTrue(hot.counts(CacheKind.ARTIFACT_INDEX).hits >= 2)
        assertTrue(hot.counts(CacheKind.CLIENT_ARTIFACT).hits > 0)
        assertTrue(hot.counts(CacheKind.IMPLEMENTATION_METHOD).hits > 0)
    }

    @Test
    fun `content order target release and policy changes invalidate dependent evidence`(@TempDir temp: Path) {
        val cp = classpath(temp)
        val store = PersistentAnalysisCache(temp.resolve("cache"))
        val scanner = ClasspathScanner(cache = store)
        fun scan(input: Classpath = cp, targets: List<ApiTarget> = jdk, options: AnalysisBoundary = boundary,
                 metadata: MetadataAllowlist = MetadataAllowlist.EMPTY, engine: ClasspathScanner = scanner): ScanResult {
            val result = engine.scan(input, targets, metadata, options)
            assertEquals(engine.scan(input, targets, metadata, options, CacheMode.BYPASS).semantic(), result.semantic())
            return result
        }
        scan()
        val stable = scan()
        assertEquals(2, stable.counts(CacheKind.CLIENT_ARTIFACT).hits)
        assertEquals(1, stable.counts(CacheKind.CONTEXTUAL_ANALYSIS).hits)

        // Only a helper changes. The unchanged application declaration index is reusable,
        // but the client's parameter/receiver evidence and contextual slice must be recomputed.
        writeJar(cp.entries[1].path, "CacheContextHelpers", replacementAlgorithm = "SHA-384")
        val changed = scan()
        assertEquals(1, changed.counts(CacheKind.ARTIFACT_INDEX).hits)
        assertEquals(2, changed.counts(CacheKind.CLIENT_ARTIFACT).misses)
        assertEquals(1, changed.counts(CacheKind.CONTEXTUAL_ANALYSIS).misses)
        val known = changed.contextualCalls.flatMap { it.arguments }.map { it.evidence }
        assertTrue(ArgumentEvidence.Known(MetadataValue.Text("SHA-384")) in known)
        assertFalse(ArgumentEvidence.Known(MetadataValue.Text("SHA-256")) in known)

        val reordered = scan(cp.copy(entries = cp.entries.reversed()))
        assertEquals(2, reordered.counts(CacheKind.ARTIFACT_INDEX).hits)
        assertEquals(2, reordered.counts(CacheKind.CLIENT_ARTIFACT).misses)
        val moved = Files.createDirectory(temp.resolve("relocated"))
        val relocated = cp.copy(entries = cp.entries.map { entry ->
            entry.copy(path = Files.copy(entry.path, moved.resolve(entry.path.fileName)))
        })
        assertEquals(2, scan(relocated).counts(CacheKind.ARTIFACT_INDEX).hits)
        assertEquals(2, scan(relocated).counts(CacheKind.CLIENT_ARTIFACT).hits)
        val release = if (cp.targetJavaRelease == 8) 11 else 8
        assertEquals(2, scan(cp.copy(targetJavaRelease = release)).counts(CacheKind.ARTIFACT_INDEX).misses)
        assertTrue(scan(targets = jdk + ApiTarget.Jar(cp.entries[1].path)).counts(CacheKind.CLIENT_ARTIFACT).misses > 0)
        assertEquals(2, scan(options = boundary.copy(trace = boundary.trace.copy(maxDepth = 23))).counts(CacheKind.CLIENT_ARTIFACT).misses)
        assertEquals(2, scan(options = boundary.copy(interprocedural = boundary.interprocedural.copy(maxDepth = 5)))
            .counts(CacheKind.CLIENT_ARTIFACT).misses)
        val factory = MethodSignature("java/security/MessageDigest", "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;")
        val policy = MetadataAllowlist.of(mapOf(ArgumentKey(factory, 0) to setOf(MetadataValue.Text("SHA-384"))),
            labels = mapOf(ArgumentKey(factory, 0) to mapOf(MetadataValue.Text("SHA-384") to "Digest alias")))
        val withPolicy = scan(metadata = policy)
        assertEquals(2, withPolicy.counts(CacheKind.CLIENT_ARTIFACT).misses)
        assertTrue(withPolicy.contextualCalls.flatMap { it.arguments }.any { "Digest alias" in it.semanticLabels.values })

        fun ruleVersion(version: String) = ClasspathScanner(cache = store, knowledgeBase = StandardCryptoKnowledgeBase.withAdditional(
            object : CryptoRulePack {
                override val info = RulePackInfo("cache-test", version, emptyList())
                override val rules = emptyList<CryptoRule>()
            }))
        scan(engine = ruleVersion("1"))
        assertEquals(2, scan(engine = ruleVersion("2")).counts(CacheKind.CLIENT_ARTIFACT).misses)
    }

    @Test
    fun `corruption recomputes and repairs records while unrelated files survive clear`(@TempDir temp: Path) {
        val cp = classpath(temp)
        val store = PersistentAnalysisCache(temp.resolve("cache"))
        val scanner = ClasspathScanner(cache = store)
        val cold = scanner.scan(cp, jdk, analysisBoundary = boundary)
        val entry = files(store).first { it.fileName.toString().startsWith("client_artifact-") }
        Files.write(entry, byteArrayOf(1, 2, 3))
        val repaired = scanner.scan(cp, jdk, analysisBoundary = boundary)
        assertEquals(cold.semantic(), repaired.semantic())
        assertEquals(1, repaired.counts(CacheKind.CLIENT_ARTIFACT).invalidEntries)
        assertEquals(1, repaired.counts(CacheKind.CLIENT_ARTIFACT).writes)
        assertEquals(2, scanner.scan(cp, jdk, analysisBoundary = boundary).counts(CacheKind.CLIENT_ARTIFACT).hits)
        val unrelated = Files.writeString(store.entriesDirectory.resolve("keep.txt"), "not a cache entry")
        val count = files(store).count { it.fileName.toString().endsWith(".entry") }
        assertEquals(count, store.clear())
        assertEquals("not a cache entry", Files.readString(unrelated))
        assertEquals(0, store.clear())
    }

    @Test
    fun `bypass refresh read only and write failures do not change evidence`(@TempDir temp: Path) {
        val cp = classpath(temp)
        val store = PersistentAnalysisCache(temp.resolve("cache"))
        val scanner = ClasspathScanner(cache = store)
        fun scan(mode: CacheMode) = scanner.scan(cp, jdk, analysisBoundary = boundary, cacheMode = mode)
        val fresh = scan(CacheMode.BYPASS)
        assertFalse(Files.exists(store.entriesDirectory))
        assertEquals(0, fresh.cacheStatistics!!.misses)
        assertEquals(0, scan(CacheMode.READ_ONLY).cacheStatistics!!.writes)
        assertFalse(Files.exists(store.entriesDirectory))
        assertTrue(scan(CacheMode.READ_WRITE).cacheStatistics!!.writes > 0)
        assertTrue(scan(CacheMode.READ_ONLY).cacheStatistics!!.hits > 0)
        val refreshed = scan(CacheMode.REFRESH)
        assertEquals(fresh.semantic(), refreshed.semantic())
        assertEquals(0, refreshed.cacheStatistics!!.hits)
        assertTrue(refreshed.cacheStatistics.writes > 0)
        val blocked = Files.writeString(temp.resolve("not-a-directory"), "block")
        val unavailable = ClasspathScanner(cache = PersistentAnalysisCache(blocked)).scan(cp, jdk, analysisBoundary = boundary)
        assertEquals(fresh.semantic(), unavailable.semantic())
        assertTrue(unavailable.cacheStatistics!!.byKind.values.sumOf { it.ioFailures } > 0)
        val tiny = ClasspathScanner(cache = PersistentAnalysisCache(temp.resolve("tiny"), maxEntryBytes = 10))
            .scan(cp, jdk, analysisBoundary = boundary)
        assertEquals(fresh.semantic(), tiny.semantic())
        assertTrue(tiny.cacheStatistics!!.byKind.values.sumOf { it.skippedSize } > 0)
    }

    @Test
    fun `incomplete contextual results and artifact declarations are not persisted`(@TempDir temp: Path) {
        val cp = classpath(temp)
        val store = PersistentAnalysisCache(temp.resolve("cache"))
        val scanner = ClasspathScanner(cache = store)
        val limited = boundary.copy(interprocedural = boundary.interprocedural.copy(maxMethodAnalyses = 1))
        val cold = scanner.scan(cp, jdk, analysisBoundary = limited)
        assertTrue(cold.diagnostics.any { it.code == DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE })
        assertEquals(1, cold.counts(CacheKind.CONTEXTUAL_ANALYSIS).skippedIncomplete)
        val repeat = scanner.scan(cp, jdk, analysisBoundary = limited)
        assertEquals(cold.semantic(), repeat.semantic())
        assertEquals(0, repeat.counts(CacheKind.CONTEXTUAL_ANALYSIS).hits)
        assertEquals(2, repeat.counts(CacheKind.CLIENT_ARTIFACT).hits)

        val invalid = temp.resolve("invalid.jar")
        JarOutputStream(Files.newOutputStream(invalid)).use { jar ->
            jar.putNextEntry(JarEntry("Broken.class"))
            jar.write(byteArrayOf(1, 2, 3))
            jar.closeEntry()
        }
        val malformed = cp.copy(entries = cp.entries + ClasspathEntry(invalid))
        val broken = scanner.scan(malformed, jdk, analysisBoundary = boundary)
        assertTrue(broken.diagnostics.any { it.code == DiagnosticCode.CLASS_PARSE_FAILED })
        assertEquals(1, broken.counts(CacheKind.ARTIFACT_INDEX).skippedIncomplete)
        assertEquals(0, broken.counts(CacheKind.CLIENT_ARTIFACT).hits)
        assertEquals(broken.semantic(), scanner.scan(malformed, jdk, analysisBoundary = boundary).semantic())
    }

    @Test
    fun `changed input during analysis discards staged entries and rescans`(@TempDir temp: Path) {
        val cp = classpath(temp)
        val store = PersistentAnalysisCache(temp.resolve("cache"))
        val delegate = AsmBytecodeAnalyzer()
        val analyzer = object : BytecodeAnalyzer by delegate {
            override val cacheIdentity = "snapshot-change-test"
            private var changed = false
            override fun scan(bytes: ByteArray, matcher: ApiMatcher, metadata: MetadataAllowlist,
                              lookup: ClassBytecodeLookup, effects: CallEffectLookup): BytecodeAnalysisResult {
                if (!changed) {
                    changed = true
                    writeJar(cp.entries[1].path, "CacheContextHelpers", replacementAlgorithm = "SHA-384")
                }
                return delegate.scan(bytes, matcher, metadata, lookup, effects)
            }
        }
        val result = ClasspathScanner(analyzer = analyzer, cache = store).scan(cp, jdk, analysisBoundary = boundary)
        assertTrue(result.cacheStatistics!!.snapshotChanged)
        assertEquals(0, result.cacheStatistics.writes)
        assertFalse(Files.exists(store.entriesDirectory))
        assertTrue(result.diagnostics.any { it.code == DiagnosticCode.CACHE_INPUT_CHANGED })
        val fresh = ClasspathScanner().scan(cp, jdk, analysisBoundary = boundary)
        assertEquals(fresh, result.semantic().copy(diagnostics = result.diagnostics.filterNot { it.code == DiagnosticCode.CACHE_INPUT_CHANGED }))
    }

    private fun ScanResult.semantic() = copy(cacheStatistics = null)
    private fun ScanResult.counts(kind: CacheKind) = requireNotNull(cacheStatistics).byKind.getValue(kind)
    private fun files(store: PersistentAnalysisCache) = Files.list(store.entriesDirectory).use { it.toList() }
    private fun export(result: ScanResult, serialNumber: UUID) = CycloneDxExporter().generate(CbomExportInput(app, result.cryptoInventory,
        result.artifacts.map { it.provenance() }, diagnostics = result.diagnostics.map { ExportDiagnostic(it.code.name, it.location, it.message) },
        serialNumber = serialNumber))

    private fun classpath(temp: Path): Classpath {
        val appJar = temp.resolve("app.jar")
        val helperJar = temp.resolve("helper.jar")
        writeJar(appJar, "CacheContextClients")
        writeJar(helperJar, "CacheContextHelpers")
        return Classpath(listOf(ClasspathEntry(appJar, app, ClasspathRole.APPLICATION),
            ClasspathEntry(helperJar, helper, ClasspathRole.RUNTIME_DEPENDENCY)))
    }

    private fun writeJar(output: Path, prefix: String, replacementAlgorithm: String? = null) {
        JarFile(System.getProperty("cbom.fixture.extension")).use { source ->
            JarOutputStream(Files.newOutputStream(output)).use { jar ->
                val entries = source.entries().asSequence().filter {
                    it.name.startsWith("net/codesup/cbom/fixture/extension/context/$prefix") && it.name.endsWith(".class")
                }.toList()
                assertTrue(entries.isNotEmpty())
                for (entry in entries) {
                    jar.putNextEntry(JarEntry(entry.name).apply { time = 0 })
                    val bytes = source.getInputStream(entry).use { it.readAllBytes() }
                    jar.write(if (replacementAlgorithm == null) bytes else replaceAlgorithm(bytes, replacementAlgorithm))
                    jar.closeEntry()
                }
            }
        }
    }

    /** A harmless second version of the binary helper, not a change to the client or its signature. */
    private fun replaceAlgorithm(bytes: ByteArray, replacement: String): ByteArray {
        val reader = ClassReader(bytes)
        val writer = ClassWriter(reader, 0)
        reader.accept(object : ClassVisitor(Opcodes.ASM9, writer) {
            override fun visitMethod(access: Int, name: String, descriptor: String, signature: String?,
                                     exceptions: Array<out String>?): MethodVisitor {
                val target = super.visitMethod(access, name, descriptor, signature, exceptions)
                return if (name != "create") target else object : MethodVisitor(Opcodes.ASM9, target) {
                    override fun visitVarInsn(opcode: Int, index: Int) {
                        if (opcode == Opcodes.ALOAD && index == 0) super.visitLdcInsn(replacement)
                        else super.visitVarInsn(opcode, index)
                    }
                }
            }
        }, 0)
        return writer.toByteArray()
    }
}
