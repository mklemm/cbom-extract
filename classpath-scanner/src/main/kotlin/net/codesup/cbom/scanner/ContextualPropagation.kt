package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.*

/** Select a backwards client call slice; resolve only exact, in-scope bodies. */
internal class ContextualPropagation(
    private val analyzer: BytecodeAnalyzer,
    private val index: PublicApiIndex,
    private val lookup: ClassBytecodeLookup,
    private val boundary: ImplementationBoundary,
    private val options: InterproceduralOptions,
    private val metadata: MetadataAllowlist,
    private val effects: CallEffectLookup,
    private val report: (ScanDiagnostic) -> Unit,
) {
    fun analyze(calls: List<MethodCallReference>, roots: List<CallOccurrence>, trace: ImplementationTrace): List<Invocation> {
        if (!options.enabled || (roots.isEmpty() && options.entryPoints.isEmpty())) return emptyList()
        val implementation = trace.methods.filter {
            it.method.artifact != null && it.status in setOf(TraceMethodStatus.SCANNED, TraceMethodStatus.INCOMPLETE)
        }.mapTo(HashSet()) { it.method.signature }
        fun allowed(caller: MethodSignature, invoked: MethodSignature, kind: InvocationKind, resolved: ResolvedMethod): Boolean {
            val source = index.definition(caller.owner)
            val target = resolved.description.signature
            return source != null && resolved.description.hasCode && when {
                boundary.client(source) && boundary.client(resolved.owner) -> true
                // Do not turn untraced implementation capabilities into new usage roots.
                boundary.client(source) && target in implementation && index.match(invoked, kind) != null -> true
                caller in implementation && target in implementation -> true
                else -> false
            }
        }
        val resolver = ExactCallResolver { caller, invoked, kind ->
            val resolved = index.resolve(invoked, kind)
            if (resolved == null || !allowed(caller, invoked, kind, resolved)) null else {
                val target = resolved.description.signature
                val callerDescription = index.definition(caller.owner)?.description
                val direct = kind == InvocationKind.STATIC ||
                    (kind == InvocationKind.SPECIAL && (invoked.name == "<init>" || caller.owner == invoked.owner || resolved.description.isPrivate ||
                        callerDescription?.superName == invoked.owner || invoked.owner in callerDescription?.interfaces.orEmpty())) ||
                    resolved.description.isFinal || resolved.description.isPrivate || resolved.owner.description.isFinal ||
                    index.definition(invoked.owner)?.description?.isFinal == true
                target.takeIf { direct }
            }
        }
        val allocationDispatch = AllocationDispatchResolver { caller, invoked, kind, types, unknown ->
            val targets = linkedMapOf<MethodSignature, MutableSet<String>>()
            var unresolved = unknown
            for (type in types.sorted()) {
                val body = index.allocatedBody(type, invoked, kind)
                if (body == null || !allowed(caller, invoked, kind, body)) unresolved = true
                else targets.getOrPut(body.description.signature) { linkedSetOf() }.add(type)
            }
            if (targets.size > options.maxDispatchTargets) {
                report(ScanDiagnostic(DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE, caller.toString(), "Allocation dispatch target limit reached"))
                unresolved = true
            }
            AllocationDispatchResolution(targets.entries.take(options.maxDispatchTargets).map { AllocationDispatchTarget(it.key, it.value.toSet()) }, unresolved)
        }
        val incoming = mutableMapOf<MethodSignature, MutableSet<MethodSignature>>()
        val outgoing = mutableMapOf<MethodSignature, MutableSet<MethodSignature>>()
        val hasHelper = mutableSetOf<MethodSignature>()
        val possible = mutableMapOf<Pair<MethodSignature, InvocationKind>, Pair<List<ResolvedMethod>, Boolean>>()
        for (call in calls.takeIf { options.entryPoints.isEmpty() }.orEmpty()) {
            val caller = call.site.caller
            val match = index.match(call.invoked, call.kind)
            if (match != null && effects.effect(call.invoked, call.kind, match) != CallEffect.UNKNOWN) continue
            val exact = resolver.resolve(caller, call.invoked, call.kind)
            val targets = if (exact != null) listOf(exact) else {
                if (call.kind !in setOf(InvocationKind.VIRTUAL, InvocationKind.INTERFACE) || index.resolve(call.invoked, call.kind)?.description?.isPublic != true) continue
                val key = call.invoked to call.kind
                if (key !in possible && possible.size >= options.maxVirtualRootQueries) {
                    report(ScanDiagnostic(DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE, "virtual-root-slice", "Virtual root-slice query budget exceeded"))
                    continue
                }
                val (bodies, limited) = possible.getOrPut(key) {
                    // The client call slice cannot be exhausted by unrelated provider
                    // implementations. Count only bodies that can actually enter it.
                    index.potentialBodies(call.invoked, call.kind, options.maxDispatchTargets) { body ->
                        boundary.client(body.owner) || (match != null && body.description.signature in implementation)
                    }
                }
                if (limited) report(ScanDiagnostic(DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE, call.invoked.toString(), "Virtual root-slice candidate limit reached"))
                bodies.filter { allowed(caller, call.invoked, call.kind, it) }.map { it.description.signature }
            }
            if (targets.isNotEmpty()) hasHelper += caller
            for (target in targets) {
                if (index.definition(target.owner)?.let(boundary::client) != true) continue
                incoming.getOrPut(target) { linkedSetOf() }.add(caller)
                outgoing.getOrPut(caller) { linkedSetOf() }.add(target)
            }
        }
        val seed = roots.map { it.invocation.caller }.distinct().filter { it in hasHelper || it in incoming }
        val relevant = linkedSetOf<MethodSignature>()
        val queue = ArrayDeque(seed)
        while (queue.isNotEmpty()) {
            val method = queue.removeFirst()
            if (relevant.add(method)) incoming[method].orEmpty().forEach(queue::addLast)
        }
        // Prefer methods with no exact caller in this slice. Break cycles by selecting an
        // uncovered representative; the baseline is retained for unresolved/external calls.
        val candidates = relevant.sortedBy(MethodSignature::toString)
        val selected = mutableListOf<MethodSignature>()
        val covered = mutableSetOf<MethodSignature>()
        fun cover(root: MethodSignature) {
            selected += root
            val work = ArrayDeque(listOf(root))
            while (work.isNotEmpty()) {
                val current = work.removeFirst()
                if (covered.add(current)) outgoing[current].orEmpty().filter { it in relevant }.forEach(work::addLast)
            }
        }
        candidates.filter { incoming[it].orEmpty().none(relevant::contains) }.forEach(::cover)
        candidates.filterNot(covered::contains).forEach { if (it !in covered) cover(it) }
        if (options.entryPoints.isNotEmpty()) {
            selected.clear()
            for (entry in options.entryPoints.sortedBy(MethodSignature::toString)) {
                val owner = index.definition(entry.owner)
                if (owner != null && boundary.client(owner) && owner.description.methods.any { it.signature == entry && it.hasCode }) selected += entry
                else report(ScanDiagnostic(DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE, entry.toString(), "Declared entrypoint is not an available client body"))
            }
        }
        if (selected.isEmpty()) return emptyList()
        val locations = MethodLocationLookup { method ->
            index.definition(method.owner)?.let { entry ->
                val artifact = entry.artifact
                MethodLocation(entry.classEntry, artifact?.kind?.name ?: "JDK_IMAGE",
                    artifact?.entry?.path?.toString(), artifact?.sha256, artifact?.entry?.component,
                    artifact?.entry?.role, entry.jdkPath?.let { Runtime.version().toString() })
            }
        }
        val result = analyzer.analyzeContexts(ContextualAnalysisRequest(selected, resolver, lookup, index, metadata, effects, options, locations, allocationDispatch))
        for (failure in result.failures) report(ScanDiagnostic(DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE,
            failure.method.toString(), failure.reason))
        return result.invocations
    }
}
