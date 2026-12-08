package net.codesup.cbom.analysis

import kotlinx.serialization.Serializable

/** A bytecode site, optionally qualified by a bounded call context. */
@Serializable
data class ObjectIdentity(val caller: MethodSignature, val instructionIndex: Int, val kind: ObjectIdentityKind,
                          val context: AnalysisContext? = null)
@Serializable
enum class ObjectIdentityKind { ALLOCATION, FACTORY_RESULT, CONFIGURED_RESULT, MUTABLE_PARAMETER }

/** Reaching matched calls. Local ordinals are retained for baseline compatibility; contextual sites are authoritative. */
@Serializable
data class ReachingCalls(val instructionIndices: Set<Int> = emptySet(), val mayBeAbsent: Boolean = false,
                         val truncated: Boolean = false,
                         /** Authoritative call references when the state crosses methods. */
                         val sites: Set<ContextualCallSite> = emptySet())

@Serializable
data class ObjectStateCandidate(
    val identity: ObjectIdentity,
    val creation: ReachingCalls,
    val configuration: Map<String, ReachingCalls>,
    /** A site in a loop can represent multiple runtime objects. */
    val repeated: Boolean = false,
    /** Unmodeled effects may have changed the object; prior calls are only historical evidence. */
    val invalidated: Boolean = false,
    /** In-flight receiver state uses these dependencies to propagate escape invalidation. */
    val capturedInputs: Set<ObjectIdentity> = emptySet(),
) {
    /** A bounded positional history. Null indicates that its length or order could not be established. */
    fun additions(slot: String): List<ReachingCalls>? {
        val entries = configuration.filterKeys { it.startsWith("$slot/") }
        if ("$slot/*" in entries || entries.values.any { it.mayBeAbsent }) return null
        return List(entries.size) { entries["$slot/$it"] ?: return null }
    }
}

@Serializable
data class ObjectStateEvidence(
    val candidates: List<ObjectStateCandidate>,
    val hasUnknownAlternative: Boolean,
    /** Bounded current state of explicitly retained inputs, when requested by the consumer. */
    val retainedInputs: List<ObjectStateCandidate> = emptyList(),
)

/**
 * Explicit semantics for a matched API call. Unmodeled calls conservatively invalidate tracked
 * receiver/argument objects. Configuration can replace a setting or append to a bounded list.
 */
enum class ReceiverEffect { UNKNOWN, INITIALIZE, CONFIGURE, APPEND, PRESERVE, NONE }

/** A contract ties the returned configuration to specific inputs, independent of result identity. */
data class ResultProvenance(
    val arguments: Set<Int> = emptySet(),
    val receiver: Boolean = false,
    val orderedArguments: Set<Int> = emptySet(),
) {
    init {
        require(arguments.all { it >= 0 })
        require(arguments.containsAll(orderedArguments))
    }
}

data class CallEffect(
    val receiver: ReceiverEffect = ReceiverEffect.UNKNOWN,
    val freshResult: Boolean = false,
    val configurationSlot: String? = null,
    /** Arguments whose tracked configuration this call preserves. */
    val borrowedArguments: Set<Int> = emptySet(),
    /** A curated final instance factory whose API contract guarantees a new object. */
    val instanceFactory: Boolean = false,
    val resultProvenance: ResultProvenance? = null,
    /** Borrowed mutable arguments retained by the receiver after the call. */
    val capturedArguments: Set<Int> = emptySet(),
    /** This mutation can change evidence held by a previously configured dependent. */
    val invalidateDependents: Boolean = false,
    val snapshotRetainedInputs: Boolean = false,
) {
    val resultKind: ObjectIdentityKind? get() = when {
        freshResult -> ObjectIdentityKind.FACTORY_RESULT
        resultProvenance != null -> ObjectIdentityKind.CONFIGURED_RESULT
        else -> null
    }

    init {
        require((receiver == ReceiverEffect.CONFIGURE || receiver == ReceiverEffect.APPEND) == (configurationSlot != null))
        require(configurationSlot == null || configurationSlot.isNotBlank())
        require(borrowedArguments.all { it >= 0 })
        require(borrowedArguments.containsAll(capturedArguments))
        require(!instanceFactory || freshResult)
        require(!freshResult || resultProvenance == null)
    }

    companion object { val UNKNOWN = CallEffect() }
}

fun interface CallEffectLookup {
    fun effect(invoked: MethodSignature, kind: InvocationKind, match: ApiMatch): CallEffect
    fun auxiliaryEffect(invoked: MethodSignature): CallEffect = CallEffect.UNKNOWN
    fun tracksMutableParameter(type: String): Boolean = false

    companion object { val EMPTY = CallEffectLookup { _, _, _ -> CallEffect.UNKNOWN } }
}
