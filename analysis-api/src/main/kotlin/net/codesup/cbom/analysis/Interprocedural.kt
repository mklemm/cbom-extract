package net.codesup.cbom.analysis

import kotlinx.serialization.Serializable

/** Effective classpath method and real bytecode instruction ordinal; no runtime claim. */
@Serializable
data class PhysicalCallSite(val caller: MethodSignature, val instructionIndex: Int)

/** Physical binary provenance for helpers that may not themselves contain a crypto call. */
@Serializable
data class MethodLocation(val classEntry: String, val artifactKind: String, val location: String?,
                          val sha256: String?, val component: ComponentIdentity? = null,
                          val role: ClasspathRole? = null, val jdkRuntimeVersion: String? = null)

fun interface MethodLocationLookup {
    fun find(method: MethodSignature): MethodLocation?
    companion object { val EMPTY = MethodLocationLookup { null } }
}

/** A bounded static calling context. It contains locations, never raw parameter values. */
@Serializable
data class AnalysisContext(val root: MethodSignature, val callSites: List<PhysicalCallSite> = emptyList(),
                           val methodLocations: Map<MethodSignature, MethodLocation> = emptyMap(),
                           val dispatches: List<ContextualDispatch> = emptyList(),
                           val rootKind: ContextRootKind = ContextRootKind.REFERENCE_SLICE) {
    fun enter(site: PhysicalCallSite, target: MethodSignature, location: MethodLocation?, dispatch: ContextualDispatch? = null) =
        copy(callSites = callSites + site, methodLocations = if (location == null) methodLocations else methodLocations + (target to location),
            dispatches = dispatches + listOfNotNull(dispatch))
}

@Serializable
enum class ContextRootKind { REFERENCE_SLICE, DECLARED_ENTRYPOINT }

/** A selected body under one possible allocation-driven dispatch. Other targets are not
 * silently discarded. These are bytecode symbols, not runtime dispatch observations. */
@Serializable
data class DispatchAllocation(val receiverType: String, val site: PhysicalCallSite,
    val root: MethodSignature?, val callSites: List<PhysicalCallSite>, val location: MethodLocation?)

@Serializable
data class ContextualDispatch(val site: PhysicalCallSite, val invoked: MethodSignature, val kind: InvocationKind,
    val selected: MethodSignature, val receiverTypes: Set<String>, val candidateTargets: Set<MethodSignature>,
    val hasUnknownAlternative: Boolean, val callDepth: Int,
    /** Allocation sites and their binary provenance; no raw values or recursive context graph. */
    val allocations: List<DispatchAllocation> = emptyList())

@Serializable
data class ContextualCallSite(val site: PhysicalCallSite, val context: AnalysisContext)

@Serializable
data class MethodCallReference(val site: PhysicalCallSite, val invoked: MethodSignature, val kind: InvocationKind)

/** The classpath orchestrator may return only an unambiguous, in-scope body. */
fun interface ExactCallResolver {
    fun resolve(caller: MethodSignature, invoked: MethodSignature, kind: InvocationKind): MethodSignature?
}

data class AllocationDispatchTarget(val method: MethodSignature, val receiverTypes: Set<String>)
data class AllocationDispatchResolution(val targets: List<AllocationDispatchTarget> = emptyList(),
    val hasUnknownAlternative: Boolean = true)

/** Resolve only proven allocation types; unknown/out-of-scope bodies remain possible. */
fun interface AllocationDispatchResolver {
    fun resolve(caller: MethodSignature, invoked: MethodSignature, kind: InvocationKind,
        receiverTypes: Set<String>, hasUnknownAlternative: Boolean): AllocationDispatchResolution
    companion object { val EMPTY = AllocationDispatchResolver { _, _, _, _, _ -> AllocationDispatchResolution() } }
}

data class InterproceduralOptions(
    val enabled: Boolean = false,
    val maxDepth: Int = 6,
    val maxRoots: Int = 256,
    val maxIndexedCalls: Int = 200_000,
    val maxMethodAnalyses: Int = 2_000,
    val maxVariantsPerMethod: Int = 64,
    val maxTotalFrameCells: Long = 8_000_000,
    /** Retained selected-body environments; repeated class reads are charged conservatively. */
    val maxLoadedClassBytes: Long = 64L * 1024 * 1024,
    /** Maximum simultaneous virtual bodies evaluated at a call. */
    val maxDispatchTargets: Int = 8,
    val maxVirtualRootQueries: Int = 4096,
    /** Maximum visits to the same declaration within one call context, including its initial visit. */
    val maxRecursiveVisits: Int = 4,
    /** Explicit client method roots; empty retains the backwards reference slice heuristic. */
    val entryPoints: Set<MethodSignature> = emptySet(),
) {
    init {
        require(maxDepth in 1..16 && maxRoots > 0 && maxIndexedCalls > 0 &&
            maxMethodAnalyses > 0 && maxVariantsPerMethod > 0 && maxTotalFrameCells > 0 && maxLoadedClassBytes > 0)
        require(maxDispatchTargets in 1..8 && maxRecursiveVisits in 1..16 && maxVirtualRootQueries > 0)
        require(enabled || entryPoints.isEmpty()) { "Declared entrypoints require interprocedural analysis" }
    }
}

/** Internal analysis boundary: only approved invocation evidence crosses back to the caller. */
data class ContextualAnalysisRequest(
    val roots: List<MethodSignature>,
    val resolver: ExactCallResolver,
    val lookup: ClassBytecodeLookup,
    val matcher: ApiMatcher,
    val metadata: MetadataAllowlist,
    val effects: CallEffectLookup,
    val options: InterproceduralOptions,
    val locations: MethodLocationLookup = MethodLocationLookup.EMPTY,
    val allocationDispatch: AllocationDispatchResolver = AllocationDispatchResolver.EMPTY,
)

/** Build-tool configuration format uses an exact JVM signature, not fuzzy method selection. */
fun parseEntrypoint(value: String): MethodSignature {
    val separator = value.indexOf('#')
    val descriptorStart = value.indexOf('(', separator + 1)
    require(separator > 0 && descriptorStart > separator + 1 && ')' in value.substring(descriptorStart) &&
        value.none(Char::isWhitespace)) { "Expected entrypoint in owner#method(JVM-descriptor)return-type form" }
    val owner = value.substring(0, separator).replace('.', '/')
    require(owner.split('/').all { it.isNotBlank() } && !owner.contains(';')) { "Invalid entrypoint owner" }
    return MethodSignature(owner, value.substring(separator + 1, descriptorStart), value.substring(descriptorStart))
}

/** Includes caller/return/receiver provenance, not just the occurrence's own context. */
fun Invocation.analysisContexts(): Set<AnalysisContext> = buildSet {
    fun addContext(context: AnalysisContext?) { if (context != null) add(context) }
    fun site(site: ContextualCallSite?) = addContext(site?.context)
    fun calls(calls: ReachingCalls) = calls.sites.forEach(::site)
    fun state(state: ObjectStateEvidence?) = state?.let { it.candidates + it.retainedInputs }?.forEach { candidate ->
        addContext(candidate.identity.context)
        calls(candidate.creation)
        candidate.configuration.values.forEach(::calls)
    }
    addContext(context)
    addContext(producedObject?.context)
    state(receiverState)
    arguments.forEach { argument ->
        state(argument.objectState)
        argument.orderedObjects?.forEach(::state)
        for (origin in argument.origins) when (origin) {
            is ArgumentOrigin.Literal -> site(origin.site)
            is ArgumentOrigin.Field -> site(origin.site)
            is ArgumentOrigin.LocalVariable -> addContext(origin.context)
            is ArgumentOrigin.CallerParameter -> addContext(origin.context)
            is ArgumentOrigin.Computation -> site(origin.site)
            is ArgumentOrigin.ConfigurationRead -> site(origin.site)
            is ArgumentOrigin.PassedArgument -> { site(origin.site); addContext(origin.targetContext) }
            is ArgumentOrigin.ReturnedValue -> { site(origin.site); addContext(origin.targetContext) }
        }
    }
}
