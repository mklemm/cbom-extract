package net.codesup.cbom.analysis

import kotlinx.serialization.Serializable

/** Allocation-site identity, optionally qualified by a bounded call context; not a runtime identifier. */
@Serializable
data class ObjectIdentity(val caller: MethodSignature, val instructionIndex: Int, val kind: ObjectIdentityKind,
                          val context: AnalysisContext? = null)
@Serializable
enum class ObjectIdentityKind { ALLOCATION, FACTORY_RESULT }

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
)

@Serializable
data class ObjectStateEvidence(val candidates: List<ObjectStateCandidate>, val hasUnknownAlternative: Boolean)

/**
 * Explicit semantics for a matched API call. Unmodeled calls conservatively invalidate tracked
 * receiver/argument objects. A configuration slot describes a replacement, not an additive update.
 */
enum class ReceiverEffect { UNKNOWN, INITIALIZE, CONFIGURE, PRESERVE, NONE }

data class CallEffect(
    val receiver: ReceiverEffect = ReceiverEffect.UNKNOWN,
    val freshResult: Boolean = false,
    val configurationSlot: String? = null,
    /** Explicitly borrowed object arguments (all others are treated as potentially escaping). */
    val borrowedArguments: Set<Int> = emptySet(),
    /** A curated final instance factory whose API contract guarantees a new object. */
    val instanceFactory: Boolean = false,
) {
    init {
        require((receiver == ReceiverEffect.CONFIGURE) == (configurationSlot != null))
        require(configurationSlot == null || configurationSlot.isNotBlank())
        require(borrowedArguments.all { it >= 0 })
        require(!instanceFactory || freshResult)
    }

    companion object { val UNKNOWN = CallEffect() }
}

fun interface CallEffectLookup {
    fun effect(invoked: MethodSignature, kind: InvocationKind, match: ApiMatch): CallEffect

    companion object { val EMPTY = CallEffectLookup { _, _, _ -> CallEffect.UNKNOWN } }
}
