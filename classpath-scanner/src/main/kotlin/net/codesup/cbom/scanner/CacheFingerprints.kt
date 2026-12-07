package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.*
import net.codesup.cbom.bytecode.AsmBytecodeAnalyzer
import net.codesup.cbom.cache.*
import net.codesup.cbom.rules.CryptoKnowledgeBase
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.ConcurrentHashMap

/** Keys omit raw abstract values; resolution-dependent evidence uses the entire ordered scope. */
internal class CacheFingerprints private constructor(private val engine: String, private val release: Int, private val maxClassBytes: Int) {
    fun index(artifact: ScannedArtifact) = CacheKey.of(CacheKind.ARTIFACT_INDEX,
        AnalysisFingerprint("index-v1").add(engine).add(release).add(maxClassBytes)
            .add(artifact.kind.name).add(artifact.sha256).finish())

    fun resolution(artifacts: List<ScannedArtifact>, targets: List<ApiTarget>, boundary: AnalysisBoundary,
                   metadata: MetadataAllowlist, knowledge: CryptoKnowledgeBase): String? {
        val hash = AnalysisFingerprint("resolution-v1").add(engine).add(release).add(maxClassBytes)
            .add(metadata.fingerprint()).add(knowledge.cacheFingerprint())
        if (ApiTarget.JdkCrypto in targets) hash.add(jdkImage ?: return null)
        hash.add(artifacts.size)
        artifacts.forEach { hash.artifact(it) }
        hash.add(targets.size)
        for (target in targets) when (target) {
            ApiTarget.JdkCrypto -> hash.add("jdk")
            ApiTarget.BouncyCastle -> hash.add("bc")
            is ApiTarget.Jar -> hash.add("jar").add(target.path.normalized())
            is ApiTarget.JarNamed -> hash.add("name").add(target.fileName)
            is ApiTarget.Dependency -> hash.add("dependency").add(target.group).add(target.name).add(target.version)
        }
        fun paths(values: Set<Path>?) {
            hash.add(values?.size ?: -1)
            values?.map { it.normalized() }?.sorted()?.forEach { hash.add(it) }
        }
        hash.add(boundary.inferWholeTargetArtifacts)
        paths(boundary.implementationArtifacts)
        hash.add(boundary.implementationPackagePrefixes.size)
        boundary.implementationPackagePrefixes.sorted().forEach { hash.add(it) }
        paths(boundary.clientArtifacts)
        boundary.trace.let { hash.add(it.maxDepth).add(it.maxMethods).add(it.traceJdkBodies) }
        boundary.interprocedural.let {
            hash.add(it.enabled).add(it.maxDepth).add(it.maxRoots).add(it.maxIndexedCalls)
                .add(it.maxMethodAnalyses).add(it.maxVariantsPerMethod).add(it.maxTotalFrameCells).add(it.maxLoadedClassBytes)
                .add(it.maxDispatchTargets).add(it.maxVirtualRootQueries).add(it.maxRecursiveVisits).add(it.entryPoints.size)
            it.entryPoints.sortedBy(MethodSignature::toString).forEach { method -> hash.add(method) }
        }
        return hash.finish()
    }

    companion object {
        fun client(scope: String, artifact: ScannedArtifact) = CacheKey.of(CacheKind.CLIENT_ARTIFACT,
            AnalysisFingerprint(scope).artifact(artifact).finish())

        fun method(scope: String, method: ImplementationMethod) = CacheKey.of(CacheKind.IMPLEMENTATION_METHOD,
            AnalysisFingerprint(scope).add(method.signature).add(method.classEntry).add(method.jdkRuntimeVersion)
                .apply { method.artifact?.let { artifact(it) } }.finish())

        fun contextual(scope: String, roots: List<CallOccurrence>, trace: ImplementationTrace,
                       calls: List<MethodCallReference>): CacheKey {
            val hash = AnalysisFingerprint(scope).add(roots.size)
            roots.forEach { hash.artifact(it.artifact).add(it.classEntry).add(it.invocation.caller).add(it.invocation.instructionIndex) }
            hash.add(trace.methods.size)
            trace.methods.forEach { hash.add(it.method.signature).add(it.method.classEntry).add(it.status.name).add(it.depth) }
            hash.add(calls.size)
            calls.forEach { hash.add(it.site.caller).add(it.site.instructionIndex).add(it.invoked).add(it.kind.name) }
            return CacheKey.of(CacheKind.CONTEXTUAL_ANALYSIS, hash.finish())
        }

        private fun Path.normalized() = toAbsolutePath().normalize().toString()
        private fun AnalysisFingerprint.artifact(artifact: ScannedArtifact) = add(artifact.entry.path.normalized())
            .add(artifact.kind.name).add(artifact.sha256).add(artifact.entry.component).add(artifact.entry.role.name)

        private val binaryHashes = ConcurrentHashMap<Path, String>()
        private val jdkImage: String? by lazy {
            runCatching { fileHash(Path.of(System.getProperty("java.home"), "lib", "modules")) }.getOrNull()
        }

        /** Include actual loaded scanner/analyzer/ASM binaries, not just a manually bumped version. */
        fun create(analyzer: BytecodeAnalyzer, release: Int, maxClassBytes: Int): CacheFingerprints? = runCatching {
            val identity = analyzer.cacheIdentity ?: return null
            val hash = AnalysisFingerprint("engine-v1").add(identity).add(Runtime.version().toString())
                .add(System.getProperty("java.vendor")).add(System.getProperty("jdk.util.jar.enableMultiRelease"))
                .add(System.getProperty("jdk.util.jar.version"))
            val loader = AsmBytecodeAnalyzer::class.java.classLoader
            val binaries = listOf(ClasspathScanner::class.java, analyzer.javaClass, BytecodeAnalyzer::class.java,
                AsmBytecodeAnalyzer::class.java, CryptoKnowledgeBase::class.java, PersistentAnalysisCache::class.java,
                Unit::class.java, kotlinx.serialization.KSerializer::class.java,
                Class.forName("kotlinx.serialization.json.Json", false, PersistentAnalysisCache::class.java.classLoader),
                Class.forName("org.objectweb.asm.ClassReader", false, loader),
                Class.forName("org.objectweb.asm.tree.ClassNode", false, loader),
                Class.forName("org.objectweb.asm.tree.analysis.Analyzer", false, loader))
            for (type in binaries) {
                val source = Path.of(type.protectionDomain.codeSource.location.toURI())
                hash.add(type.name).add(binaryHashes.computeIfAbsent(source, ::binaryHash))
            }
            CacheFingerprints(hash.finish(), release, maxClassBytes)
        }.getOrNull()

        private fun binaryHash(path: Path): String = if (Files.isRegularFile(path)) fileHash(path) else {
            val hash = AnalysisFingerprint("engine-classes-v1")
            Files.walk(path).use { stream ->
                stream.filter { Files.isRegularFile(it) && it.fileName.toString().endsWith(".class") }
                    .sorted().forEach { hash.add(path.relativize(it).toString()).add(fileHash(it)) }
            }
            hash.finish()
        }

        private fun fileHash(path: Path): String {
            val digest = MessageDigest.getInstance("SHA-256")
            Files.newInputStream(path).use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    digest.update(buffer, 0, n)
                }
            }
            return HexFormat.of().formatHex(digest.digest())
        }
    }
}
