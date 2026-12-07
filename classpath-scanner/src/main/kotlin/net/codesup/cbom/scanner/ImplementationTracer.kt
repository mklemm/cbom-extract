package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.*
import net.codesup.cbom.cache.CacheSession

/** A bounded, declaration-level trace seeded exclusively by client-side public API calls. */
internal class ImplementationTracer(
    private val analyzer: BytecodeAnalyzer,
    private val lookup: ClassBytecodeLookup,
    private val index: PublicApiIndex,
    private val boundary: ImplementationBoundary,
    private val options: ImplementationTraceOptions,
    private val metadata: MetadataAllowlist,
    private val effects: CallEffectLookup,
    private val report: (ScanDiagnostic) -> Unit,
    private val cache: CacheSession? = null,
    private val cacheScope: String? = null,
    private val diagnosticEvents: () -> Long = { 0 },
) {
    private data class Pending(val resolved: ResolvedMethod, val location: ImplementationMethod, val depth: Int)

    private val queue = ArrayDeque<Pending>()
    private val enqueued = mutableSetOf<ImplementationMethod>()
    private val methods = mutableListOf<TracedMethod>()
    private val edges = mutableListOf<TraceEdge>()
    private var inspectedBodies = 0

    private val traceMatcher = ApiMatcher { method, kind ->
        index.match(method, kind) ?: index.resolve(method, kind)?.let { declaration ->
            if (boundary.implementation(declaration.owner) || index.definition(method.owner)?.let(boundary::implementation) == true)
                ApiMatch(declaration.description.signature, emptySet(), declaration.description.parameterNames) else null
        } ?: index.definition(method.owner)?.takeIf(boundary::implementation)?.let { ApiMatch(method, emptySet()) }
    }

    fun trace(roots: List<CallOccurrence>): ImplementationTrace {
        val entries = roots.map { TraceEntryPoint(it, follow(it.invocation, 0)) }
        // Breadth-first traversal gives each declaration its minimum depth from any entry point.
        // Enqueue each declaration once, while retaining every edge (including recursion and shared paths).
        while (queue.isNotEmpty()) {
            val pending = queue.removeFirst()
            val status = inspect(pending)
            methods += TracedMethod(pending.location, pending.depth, status)
        }
        return ImplementationTrace(entries, methods.toList(), edges.toList())
    }

    private fun follow(invocation: Invocation, depth: Int): TraceDestination {
        val resolved = index.resolve(invocation.invoked, invocation.kind)
        if (resolved == null) {
            report(ScanDiagnostic(DiagnosticCode.TRACE_UNRESOLVED, invocation.invoked.toString(),
                "Implementation declaration could not be resolved"))
            return TraceDestination(null, TraceDispatch.UNRESOLVED)
        }
        if (!boundary.implementation(resolved.owner)) return TraceDestination(null, TraceDispatch.OUTSIDE_IMPLEMENTATION)
        val method = location(resolved)
        if (enqueued.add(method)) queue.addLast(Pending(resolved, method, depth))
        val declaration = resolved.description
        val direct = invocation.kind in setOf(InvocationKind.STATIC, InvocationKind.SPECIAL) ||
            declaration.isFinal || declaration.isPrivate || resolved.owner.description.isFinal ||
            index.definition(invocation.invoked.owner)?.description?.isFinal == true
        val dispatch = if (direct) TraceDispatch.DIRECT_DECLARATION else TraceDispatch.POSSIBLE_DECLARED_BODY
        return TraceDestination(method, dispatch)
    }

    private fun inspect(pending: Pending): TraceMethodStatus {
        if (!pending.resolved.description.hasCode) return TraceMethodStatus.NO_BYTECODE
        if (!options.traceJdkBodies && pending.resolved.owner.jdkPath != null) return TraceMethodStatus.JDK_BODY_DISABLED
        if (pending.depth > options.maxDepth) {
            report(ScanDiagnostic(DiagnosticCode.TRACE_LIMIT_REACHED, "implementation-trace", "Maximum trace depth reached"))
            return TraceMethodStatus.DEPTH_LIMIT
        }
        if (inspectedBodies >= options.maxMethods) {
            report(ScanDiagnostic(DiagnosticCode.TRACE_LIMIT_REACHED, "implementation-trace", "Maximum traced method count reached"))
            return TraceMethodStatus.METHOD_LIMIT
        }
        inspectedBodies++
        val key = cacheScope?.let { CacheFingerprints.method(it, pending.location) }
        val result = key?.let { cache?.read(it, BytecodeAnalysisResult.serializer()) { record ->
            record.failures.isEmpty() && record.invocations.all { call ->
                call.caller == pending.location.signature && CacheValidation.invocation(call, traceMatcher, metadata, false, index)
            }
        } } ?: run {
            val before = diagnosticEvents()
            val bytes = lookup.findClass(pending.resolved.owner.description.name) ?: return TraceMethodStatus.READ_FAILED
            val scanned = try {
                analyzer.scanMethod(bytes, pending.location.signature, traceMatcher, metadata, lookup, effects)
            } catch (_: RuntimeException) {
                report(ScanDiagnostic(DiagnosticCode.CLASS_PARSE_FAILED, "${pending.location.classEntry}#${pending.location.signature}",
                    "Could not inspect traced implementation method"))
                return TraceMethodStatus.READ_FAILED
            }
            if (key != null) cache?.stage(key, BytecodeAnalysisResult.serializer(), scanned,
                complete = scanned.failures.isEmpty() && before == diagnosticEvents() && scanned.invocations.all {
                    it.caller == pending.location.signature && CacheValidation.invocation(it, traceMatcher, metadata, false, index)
                })
            scanned
        }
        for (call in result.invocations) {
            // Intra-method unreachable bytecode is not a trace edge. Unknown reachability stays conservative.
            if (call.methodEntryReachable == false) continue
            edges += TraceEdge(pending.location, call, follow(call, pending.depth + 1))
        }
        for (failure in result.failures) {
            report(ScanDiagnostic(DiagnosticCode.ANALYSIS_INCOMPLETE,
                "${pending.location.classEntry}#${failure.method}", failure.reason))
        }
        return if (result.failures.isEmpty()) TraceMethodStatus.SCANNED else TraceMethodStatus.INCOMPLETE
    }

    private fun location(resolved: ResolvedMethod) = ImplementationMethod(
        resolved.description.signature, resolved.owner.artifact, resolved.owner.classEntry,
        resolved.owner.jdkPath?.let { Runtime.version().toString() },
    )

}
