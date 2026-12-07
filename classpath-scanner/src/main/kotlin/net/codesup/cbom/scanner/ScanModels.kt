package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.ClasspathEntry
import net.codesup.cbom.analysis.Invocation
import net.codesup.cbom.analysis.MethodSignature
import net.codesup.cbom.analysis.InterproceduralOptions
import net.codesup.cbom.model.CryptoInventory
import net.codesup.cbom.model.ArtifactProvenance
import net.codesup.cbom.cache.CacheStatistics
import java.nio.file.Path

/** Additional targets refer to actual entries in the supplied, resolved classpath. */
sealed interface ApiTarget {
    /** Public types/methods in the exported JDK cryptography namespaces of the scanner JDK. */
    data object JdkCrypto : ApiTarget

    /** Public types/methods under org.bouncycastle in the supplied classpath. */
    data object BouncyCastle : ApiTarget

    /** Select a JAR by its explicit path. */
    data class Jar(val path: Path) : ApiTarget

    /** Select a JAR by exact file name, not a substring or glob. */
    data class JarNamed(val fileName: String) : ApiTarget

    /** Select resolved dependencies using Maven/Gradle component metadata, not file name heuristics. */
    data class Dependency(val group: String, val name: String, val version: String? = null) : ApiTarget

    companion object {
        val DEFAULTS: List<ApiTarget> = listOf(JdkCrypto, BouncyCastle)
    }
}

enum class ArtifactKind { CLASS_DIRECTORY, JAR }

data class ScannedArtifact(val entry: ClasspathEntry, val kind: ArtifactKind, val sha256: String) {
    /** Public export/cache boundary; callers do not need to reconstruct provenance from filenames. */
    fun provenance() = ArtifactProvenance(kind.name, entry.path.toString(), sha256, entry.component, entry.role)
}

/**
 * Target classes are always implementation-side. By default whole target artifacts are too.
 * Supporting libraries or packages can be included without making their public APIs search targets.
 * An optional client artifact set restricts scan roots; implementation classification wins.
 */
data class AnalysisBoundary(
    val inferWholeTargetArtifacts: Boolean = true,
    val implementationArtifacts: Set<Path> = emptySet(),
    val implementationPackagePrefixes: Set<String> = emptySet(),
    val clientArtifacts: Set<Path>? = null,
    val trace: ImplementationTraceOptions = ImplementationTraceOptions(),
    val interprocedural: InterproceduralOptions = InterproceduralOptions(),
) {
    init {
        require(implementationPackagePrefixes.all { it.trim('/', '.').isNotBlank() }) {
            "Implementation package prefixes must not be empty"
        }
    }
}

data class ImplementationTraceOptions(
    /** Entry declarations are at depth zero; remaining methods are followed breadth-first. */
    val maxDepth: Int = 24,
    val maxMethods: Int = 2_000,
    val traceJdkBodies: Boolean = true,
) {
    init {
        require(maxDepth >= 0 && maxMethods > 0) { "Trace limits must be non-negative depth and positive method count" }
    }
}

data class ArtifactBoundary(
    val artifact: ScannedArtifact,
    val clientClasses: Int,
    val implementationClasses: Int,
    val excludedClasses: Int,
)

data class CallOccurrence(
    val artifact: ScannedArtifact,
    /** Physical class entry (including the selected multi-release entry, if applicable). */
    val classEntry: String,
    val invocation: Invocation,
    /** Retained for compatibility; shadowed classes are no longer eligible as discovery roots. */
    val shadowed: Boolean,
)

/** JDK image methods have no classpath artifact; their jrt location and runtime version identify them. */
data class ImplementationMethod(
    val signature: MethodSignature,
    val artifact: ScannedArtifact?,
    val classEntry: String,
    val jdkRuntimeVersion: String? = null,
)

enum class TraceDispatch {
    /** Statically bound declaration, e.g. a direct static call or constructor. */
    DIRECT_DECLARATION,
    /** A declared virtual body is a possible target, not a proven runtime receiver. */
    POSSIBLE_DECLARED_BODY,
    UNRESOLVED,
    OUTSIDE_IMPLEMENTATION,
}

data class TraceDestination(val method: ImplementationMethod?, val dispatch: TraceDispatch)

enum class TraceMethodStatus {
    SCANNED, INCOMPLETE, NO_BYTECODE, READ_FAILED, DEPTH_LIMIT, METHOD_LIMIT, JDK_BODY_DISABLED,
}

data class TracedMethod(val method: ImplementationMethod, val depth: Int, val status: TraceMethodStatus)
data class TraceEntryPoint(val occurrence: CallOccurrence, val destination: TraceDestination)
data class TraceEdge(val caller: ImplementationMethod, val invocation: Invocation, val destination: TraceDestination)

/** Root-linked graph instead of duplicating every possible path through cycles or shared methods. */
data class ImplementationTrace(
    val entryPoints: List<TraceEntryPoint> = emptyList(),
    val methods: List<TracedMethod> = emptyList(),
    val edges: List<TraceEdge> = emptyList(),
) {
    /** The only implementation-side API call evidence eligible for downstream inventory construction. */
    val publicApiCalls: List<TraceEdge> get() = edges.filter { it.invocation.match.targets.isNotEmpty() }

    /** Recover root-specific evidence from the shared graph, without enumerating cycles as paths. */
    fun publicApiCallsFrom(entryPoint: TraceEntryPoint): List<TraceEdge> {
        require(entryPoint in entryPoints) { "Entry point is not part of this trace" }
        val start = entryPoint.destination.method ?: return emptyList()
        val outgoing = edges.groupBy { it.caller }
        val queue = ArrayDeque<ImplementationMethod>().apply { add(start) }
        val visited = mutableSetOf<ImplementationMethod>()
        val calls = mutableListOf<TraceEdge>()
        while (queue.isNotEmpty()) {
            val method = queue.removeFirst()
            if (!visited.add(method)) continue
            for (edge in outgoing[method].orEmpty()) {
                if (edge.invocation.match.targets.isNotEmpty()) calls += edge
                edge.destination.method?.let(queue::addLast)
            }
        }
        return calls
    }
}

enum class DiagnosticCode {
    UNSUPPORTED_ENTRY, ARTIFACT_READ_FAILED, CLASS_READ_FAILED, CLASS_PARSE_FAILED,
    ANALYSIS_INCOMPLETE, SHADOWED_CLASS, TARGET_NOT_FOUND, AMBIGUOUS_TARGET, JDK_TARGET_UNAVAILABLE,
    JDK_RELEASE_MISMATCH, NESTED_ARCHIVE_NOT_SCANNED,
    TRACE_LIMIT_REACHED, TRACE_UNRESOLVED, CONTEXT_ANALYSIS_INCOMPLETE, CACHE_INPUT_CHANGED,
}

data class ScanDiagnostic(val code: DiagnosticCode, val location: String, val message: String)

data class ScanResult(
    val artifacts: List<ScannedArtifact>,
    /** Client-side calls across the boundary only; implementation evidence is in the trace. */
    val occurrences: List<CallOccurrence>,
    val diagnostics: List<ScanDiagnostic>,
    val boundary: List<ArtifactBoundary> = emptyList(),
    val implementationTrace: ImplementationTrace = ImplementationTrace(),
    /** Rule-normalized procedures, assets and unresolved/unclassified evidence. */
    val cryptoInventory: CryptoInventory = CryptoInventory(),
    /** Optional contextual evidence; baseline physical occurrences and trace remain unchanged. */
    val contextualCalls: List<Invocation> = emptyList(),
    /** Operational counters; not included in exported inventory. Null when no cache is configured. */
    val cacheStatistics: CacheStatistics? = null,
)
