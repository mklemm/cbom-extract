package net.codesup.cbom.cache

import kotlinx.serialization.Serializable
import net.codesup.cbom.analysis.*

/** Separate records for path-independent index data and resolution-dependent evidence. */
enum class CacheKind { ARTIFACT_INDEX, CLIENT_ARTIFACT, IMPLEMENTATION_METHOD, CONTEXTUAL_ANALYSIS }

enum class CacheMode { READ_WRITE, READ_ONLY, REFRESH, BYPASS }

@ConsistentCopyVisibility
data class CacheKey private constructor(val kind: CacheKind, val digest: String) {
    init { require(digest.matches(Regex("[0-9a-f]{64}"))) }
    internal val fileName get() = "${kind.name.lowercase(java.util.Locale.ROOT)}-$digest.entry"

    companion object {
        fun of(kind: CacheKind, fingerprint: String) =
            CacheKey(kind, AnalysisFingerprint("cbom-extract-cache-v1").add(kind.name).add(fingerprint).finish())
    }
}

data class CacheCounters(
    val hits: Int = 0,
    val misses: Int = 0,
    val writes: Int = 0,
    val invalidEntries: Int = 0,
    val ioFailures: Int = 0,
    val skippedIncomplete: Int = 0,
    val skippedSize: Int = 0,
    val bypassedReads: Int = 0,
)

/** Operational information is deliberately not included in the semantic inventory or CBOM. */
data class CacheStatistics(
    val mode: CacheMode,
    val byKind: Map<CacheKind, CacheCounters>,
    val snapshotChanged: Boolean = false,
    val disabledReason: String? = null,
    val configurationDependentResultsBypassed: Boolean = false,
) {
    val hits get() = byKind.values.sumOf { it.hits }
    val misses get() = byKind.values.sumOf { it.misses }
    val writes get() = byKind.values.sumOf { it.writes }
    val invalidEntries get() = byKind.values.sumOf { it.invalidEntries }
}

/** No absolute artifact paths in the declaration index; bind to the current scanned artifact. */
@Serializable
data class IndexedClassRecord(val classEntry: String, val description: ClassDescription)

@Serializable
data class ArtifactIndexRecord(val classes: List<IndexedClassRecord>)

@Serializable
data class LocatedInvocation(val classEntry: String, val invocation: Invocation)

@Serializable
data class ClientArtifactRecord(val invocations: List<LocatedInvocation>, val callReferences: List<MethodCallReference>)

@Serializable
data class ContextualAnalysisRecord(val invocations: List<Invocation>)
