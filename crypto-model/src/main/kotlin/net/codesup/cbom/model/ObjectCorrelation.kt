package net.codesup.cbom.model

import net.codesup.cbom.analysis.*

/** A source call remains identifiable even if it has no applicable normalization rule. */
data class StateCallLink(
    val instructionIndex: Int,
    val findingId: String?,
    val site: ContextualCallSite? = null,
)

data class StateCallLinks(
    val calls: List<StateCallLink>,
    val mayBeAbsent: Boolean,
    val truncated: Boolean,
)

/** The original parameter, linked to the call that supplied it and the intermediate calls, if any. */
data class ParameterLink(
    val parameter: NormalizedParameter,
    val sourceFindingId: String,
    val viaFindingIds: List<String> = emptyList(),
)

data class CorrelatedObject(
    val identity: ObjectIdentity,
    val creation: StateCallLinks,
    val configuration: Map<String, StateCallLinks>,
    val repeated: Boolean,
    val invalidated: Boolean,
    /** Only parameters with a unique, non-invalidated reaching source are listed here. */
    val definiteParameters: List<ParameterLink> = emptyList(),
)

data class CorrelatedObjects(
    val candidates: List<CorrelatedObject>,
    val hasUnknownAlternative: Boolean,
)

/**
 * State at the call's entry. Separate candidates and slots retain alternatives and do not
 * invent combinations of parameter sets from different receivers or control-flow paths.
 */
data class ObjectCorrelation(
    val receiver: CorrelatedObjects?,
    val arguments: Map<Int, CorrelatedObjects>,
    val producedObject: ObjectIdentity?,
    /** Proven parameters inherited from a receiver or a parameter-specification argument. */
    val effectiveParameters: List<ParameterLink>,
)
