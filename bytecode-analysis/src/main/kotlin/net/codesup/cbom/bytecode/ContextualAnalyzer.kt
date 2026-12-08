package net.codesup.cbom.bytecode

import net.codesup.cbom.analysis.*
import org.objectweb.asm.ClassReader
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.Type
import org.objectweb.asm.tree.*
import org.objectweb.asm.tree.analysis.Frame

/**
 * Bounded, call-site-sensitive analysis. The frame pass solves values/return aliases without
 * heap effects; a separate state pass applies summaries to tracked argument and return objects.
 * Only the final stabilized frames/states are materialized as allowlisted invocation evidence.
 */
internal class ContextualAnalyzer(private val asm: AsmBytecodeAnalyzer, private val request: ContextualAnalysisRequest) {
    private val options = request.options
    private val failures = linkedSetOf<AnalysisFailure>()
    private val calls = mutableListOf<Invocation>()
    private val bodies = mutableMapOf<MethodSignature, Body?>()
    private val frames = mutableMapOf<FrameKey, FrameRun?>()
    private val states = mutableMapOf<StateKey, ReceiverFlow?>()
    private val variants = mutableMapOf<MethodSignature, Int>()
    private var frameCells = 0L
    private var stateCells = 0L
    private var frameCount = 0
    private var stateCount = 0
    private var loadedBytes = 0L
    private val materialized = mutableSetOf<Pair<MethodSignature, AnalysisContext>>()

    private data class FrameKey(val method: MethodSignature, val context: AnalysisContext,
                                val parameters: Map<Int, PropagatedValue>)
    private data class StateKey(val frame: FrameKey, val initial: Map<ObjectIdentity, ObjectStateCandidate>, val repeated: Boolean)
    private data class HelperCall(val invoked: MethodSignature, val kind: InvocationKind, val exact: MethodSignature?)
    private data class Callees(val keys: List<FrameKey>, val unknown: Boolean)
    private data class Body(
        val sourceFile: String?,
        val method: MethodNode,
        val environment: BytecodeEnvironment,
        val instructions: Array<AbstractInsnNode>,
        val locations: Array<Pair<Int, Int?>>,
        val matches: List<AsmBytecodeAnalyzer.MatchedCall>,
        val effects: Map<AbstractInsnNode, CallEffect>,
        val helpers: Map<Int, HelperCall>,
        val nodeIndices: Map<AbstractInsnNode, Int>,
    )
    private data class FrameRun(val body: Body, val graph: ControlFlowGraph,
                                val frames: Array<Frame<PropagatedValue>?>, val returned: PropagatedValue?)

    fun analyze(): BytecodeAnalysisResult {
        val roots = request.roots.distinct()
        if (roots.size > options.maxRoots) incomplete(roots[options.maxRoots], "Context root limit reached")
        for (root in roots.take(options.maxRoots)) {
            val location = request.locations.find(root)
            val key = FrameKey(root, AnalysisContext(root, methodLocations = location?.let { mapOf(root to it) }.orEmpty(),
                rootKind = if (request.options.entryPoints.isEmpty()) ContextRootKind.REFERENCE_SLICE else ContextRootKind.DECLARED_ENTRYPOINT), emptyMap())
            try {
                collect(StateKey(key, emptyMap(), false))
            } catch (_: RuntimeException) {
                incomplete(root, "Contextual evidence extraction failed")
            }
        }
        return BytecodeAnalysisResult(calls.toList(), failures.toList())
    }

    private fun incomplete(method: MethodSignature, reason: String) {
        failures += AnalysisFailure(method, reason)
    }

    private fun body(signature: MethodSignature): Body? {
        if (bodies.containsKey(signature)) return bodies[signature]
        if (bodies.size >= options.maxMethodAnalyses) {
            incomplete(signature, "Contextual method-body budget exceeded")
            return null
        }
        val result = try {
            val bytes = request.lookup.findClass(signature.owner)
            if (bytes == null) null else {
                if (bytes.size > options.maxLoadedClassBytes - loadedBytes) {
                    incomplete(signature, "Contextual class-byte budget exceeded")
                    bodies[signature] = null
                    return null
                }
                loadedBytes += bytes.size
                val node = object : ClassNode(ASM9) {
                    override fun visitMethod(access: Int, name: String, descriptor: String, signatureText: String?,
                                             exceptions: Array<out String>?): MethodVisitor? =
                        if (name == signature.name && descriptor == signature.descriptor)
                            super.visitMethod(access, name, descriptor, signatureText, exceptions) else null
                }
                ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES)
                val method = node.methods.singleOrNull()?.takeIf {
                    node.name == signature.owner && it.access and (ACC_ABSTRACT or ACC_NATIVE) == 0
                }
                method?.let {
                    val instructions = it.instructions.toArray()
                    val matches = asm.matchedCalls(instructions, request.matcher)
                    val effects = asm.callEffects(instructions, matches, request.effects)
                    val helpers = instructions.mapIndexedNotNull { index, insn ->
                        val call = insn as? MethodInsnNode ?: return@mapIndexedNotNull null
                        // Documented crypto effects and the existing pure primitive/string
                        // operations take precedence over implementation assumptions.
                        if (effects[call]?.let { effect -> effect != CallEffect.UNKNOWN } == true ||
                            ConstantOperations.supports(call)) return@mapIndexedNotNull null
                        val invoked = MethodSignature(call.owner, call.name, call.desc)
                        val kind = asm.kind(call.opcode)
                        val exact = request.resolver.resolve(signature, invoked, kind)
                        if (exact != null || kind in setOf(InvocationKind.VIRTUAL, InvocationKind.INTERFACE))
                            index to HelperCall(invoked, kind, exact) else null
                    }.toMap()
                    Body(node.sourceFile, it, BytecodeEnvironment(node.name, bytes, request.lookup),
                        instructions, asm.locations(instructions), matches, effects, helpers,
                        instructions.mapIndexed { index, instruction -> instruction to index }.toMap())
                }
            }
        } catch (_: RuntimeException) { null }
        if (result == null) incomplete(signature, "Contextual method body unavailable")
        bodies[signature] = result
        return result
    }

    private fun frame(key: FrameKey): FrameRun? {
        if (frames.containsKey(key)) return frames[key]
        if (frameCount >= options.maxMethodAnalyses || variants.getOrDefault(key.method, 0) >= options.maxVariantsPerMethod) {
            incomplete(key.method, "Contextual value-analysis budget exceeded")
            return null
        }
        val body = body(key.method) ?: return null
        val cellsPerPass = body.instructions.size.toLong() * (body.method.maxLocals + body.method.maxStack + 1L)
        val cells = cellsPerPass * if (PropertiesFlow.applicable(body.method, request.lookup)) 2 else 1
        if (body.instructions.isEmpty() || body.instructions.size > 20_000 || cellsPerPass > 2_000_000 ||
            cells > options.maxTotalFrameCells - frameCells) {
            incomplete(key.method, "Contextual frame budget exceeded")
            return null
        }
        frameCount++
        variants[key.method] = variants.getOrDefault(key.method, 0) + 1
        frameCells += cells
        val result = try {
            val debug = MethodDebugInfo(key.method, body.method, key.context)
            val fields: (FieldSignature) -> FieldKnowledge = { body.environment.field(it, allowInitializer = key.method.name != "<clinit>") }
            val propertyReads = PropertiesFlow.prepare(body.method, debug, fields, request.lookup, body.effects, key.parameters)
            lateinit var interpreter: ConstantInterpreter
            interpreter = ConstantInterpreter(debug, fields,
                FreshStringBuilders(body.method), body.effects, key.parameters,
                configuration = request.lookup, propertiesReads = propertyReads, effectLookup = request.effects) { instruction, values ->
                val index = body.nodeIndices.getValue(instruction)
                val selection = callees(key, body, index, values)
                val returns = selection.keys.mapNotNull { calleeKey ->
                    frame(calleeKey)?.returned?.let { returned -> returned.copy(origins = returned.origins +
                        ArgumentOrigin.ReturnedValue(site(key, body, index), calleeKey.method, calleeKey.context)) }
                }
                val merged = returns.reduceOrNull(interpreter::merge)
                if (merged != null && (selection.unknown || returns.size != selection.keys.size)) {
                    // Retain known allocation candidates/provenance while an unmodeled
                    // alternative prevents a definite scalar or complete receiver result.
                    merged.copy(constants = null, dispatchCandidates = merged.constants ?: merged.dispatchCandidates ?: emptySet(),
                        references = merged.references.merge(ObjectReferences(unknown = merged.shape.isReference)),
                        orderedElements = null,
                        origins = merged.origins + values.fold(Origins()) { a, b -> a + b.origins } +
                            ArgumentOrigin.Computation(body.locations[index].first, "unresolved helper alternative", site(key, body, index)))
                } else merged
            }
            val graph: ControlFlowGraph
            val analyzed: Array<Frame<PropagatedValue>?>
            // Legacy jsr/ret needs ASM's subroutine machinery. Otherwise reuse ASM's
            // frame execution with a bounded branch-sensitive worklist.
            if (body.instructions.any { it.opcode == JSR || it.opcode == RET }) {
                val legacy = FlowAnalyzer(interpreter).apply { setComputeLimits(64 * 1024 * 1024, 2_000_000L) }
                analyzed = legacy.analyze(key.method.owner, body.method)
                graph = legacy
            } else {
                val pruned = PrunedFrameAnalyzer(interpreter)
                analyzed = pruned.analyze(key.method.owner, body.method)
                graph = pruned
            }
            val returned = body.instructions.indices.filter { body.instructions[it].opcode in IRETURN..ARETURN }
                .mapNotNull { i -> analyzed[i]?.let { f -> f.getStack(f.stackSize - 1) } }
                .reduceOrNull(interpreter::merge)
            FrameRun(body, graph, analyzed, returned)
        } catch (limit: ContextualFlowLimitException) {
            incomplete(key.method, limit.message ?: "Contextual flow budget exceeded")
            null
        } catch (_: Exception) {
            incomplete(key.method, "Contextual operand stack analysis failed")
            null
        }
        frames[key] = result
        return result
    }

    private fun site(key: FrameKey, body: Body, index: Int) =
        ContextualCallSite(PhysicalCallSite(key.method, body.locations[index].first), key.context)

    private fun callees(key: FrameKey, body: Body, index: Int, values: List<PropagatedValue>): Callees {
        val helper = body.helpers[index] ?: return Callees(emptyList(), true)
        val exact = helper.exact
        if (exact != null) return childFrame(key, body, index, values, exact, null)?.let { Callees(listOf(it), false) }
            ?: Callees(emptyList(), true)
        val receiver = values.firstOrNull() ?: return Callees(emptyList(), true)
        val references = receiver.references
        val types = references.allocatedTypes.values.toSet()
        if (types.isEmpty()) return Callees(emptyList(), true)
        val unknownReceiver = references.unknown || references.overflow || references.identities.any { it !in references.allocatedTypes }
        val resolution = request.allocationDispatch.resolve(key.method, helper.invoked, helper.kind, types, unknownReceiver)
        // Check the resolver boundary too: do not infer completeness if a custom resolver
        // omits a proven type, supplies an unrelated type, or exceeds our body budget.
        val valid = resolution.targets.filter { it.receiverTypes.isNotEmpty() && types.containsAll(it.receiverTypes) }
        val grouped = valid.groupBy { it.method }.map { (method, entries) -> AllocationDispatchTarget(method, entries.flatMap { it.receiverTypes }.toSet()) }
            .sortedBy { it.method.toString() }
        if (grouped.size > options.maxDispatchTargets) incomplete(key.method, "Allocation dispatch target limit reached")
        val selectedTargets = grouped.take(options.maxDispatchTargets)
        val targets = selectedTargets.mapTo(linkedSetOf()) { it.method }
        val ambiguousTypes = selectedTargets.flatMap { it.receiverTypes }.groupingBy { it }.eachCount().any { it.value > 1 }
        val incompleteDispatch = unknownReceiver || resolution.hasUnknownAlternative || valid.size != resolution.targets.size || selectedTargets.size != grouped.size || ambiguousTypes ||
            selectedTargets.flatMap { it.receiverTypes }.toSet() != types
        var unknown = incompleteDispatch
        val children = selectedTargets.mapNotNull { target ->
            val selected = references.allocatedTypes.filterValues { it in target.receiverTypes }
            val allocations = selected.map { (identity, type) ->
                DispatchAllocation(type, PhysicalCallSite(identity.caller, identity.instructionIndex), identity.context?.root,
                    identity.context?.callSites.orEmpty(), request.locations.find(identity.caller))
            }.sortedWith(compareBy({ it.receiverType }, { it.site.caller.toString() }, { it.site.instructionIndex }, { it.callSites.toString() }))
            val dispatch = ContextualDispatch(site(key, body, index).site, helper.invoked, helper.kind, target.method,
                target.receiverTypes, targets, incompleteDispatch, key.context.callSites.size, allocations)
            // This branch is conditional on the selected allocation type(s). Other receiver
            // identities are excluded only inside this child, never from the caller join.
            val narrowed = receiver.copy(references = ObjectReferences(selected.keys, allocatedTypes = selected), constants = null, dispatchCandidates = null)
            childFrame(key, body, index, listOf(narrowed) + values.drop(1), target.method, dispatch)
                ?: run { unknown = true; null }
        }
        return Callees(children, unknown)
    }

    private fun childFrame(key: FrameKey, body: Body, index: Int, values: List<PropagatedValue>, target: MethodSignature,
                           dispatch: ContextualDispatch?): FrameKey? {
        val visits = (key.context.callSites.map { it.caller } + key.method).count { it == target }
        if (visits >= options.maxRecursiveVisits || key.context.callSites.size >= options.maxDepth) {
            incomplete(key.method, if (visits > 0) "Recursive contextual call limit reached; remaining return and effects left opaque"
                else "Maximum contextual call depth reached")
            return null
        }
        val insn = body.instructions[index] as MethodInsnNode
        val args = Type.getArgumentTypes(insn.desc)
        val receiver = insn.opcode != INVOKESTATIC
        if (values.size != args.size + (if (receiver) 1 else 0)) return null
        val site = site(key, body, index)
        val context = key.context.enter(site.site, target, request.locations.find(target), dispatch)
        val parameters = linkedMapOf<Int, PropagatedValue>()
        fun seed(slot: Int, value: PropagatedValue, argument: Int) {
            parameters[slot] = value.copy(
                constants = value.constants?.takeUnless { constants -> constants.any { it is Constant.FreshBuilder } },
                dispatchCandidates = value.dispatchCandidates?.takeUnless { constants -> constants.any { it is Constant.FreshBuilder } },
                origins = value.origins + ArgumentOrigin.PassedArgument(site, target, argument, context))
        }
        var slot = 0
        if (receiver) { seed(slot++, values[0], -1) }
        for (i in args.indices) {
            seed(slot, values[i + if (receiver) 1 else 0], i)
            slot += args[i].size
        }
        return FrameKey(target, context, parameters)
    }

    private fun operands(run: FrameRun, index: Int): List<PropagatedValue>? {
        val frame = run.frames[index] ?: return null
        val call = run.body.instructions[index] as? MethodInsnNode ?: return null
        val count = Type.getArgumentTypes(call.desc).size + if (call.opcode == INVOKESTATIC) 0 else 1
        if (frame.stackSize < count) return null
        return List(count) { frame.getStack(frame.stackSize - count + it) }
    }

    private fun state(key: StateKey): ReceiverFlow? {
        if (states.containsKey(key)) return states[key]
        val run = frame(key.frame) ?: return null
        // Charge an upper bound because each instruction may carry up to 128 objects.
        val cells = run.body.instructions.size.toLong() * 128
        if (stateCount >= options.maxMethodAnalyses || cells > options.maxTotalFrameCells - stateCells) {
            incomplete(key.frame.method, "Contextual receiver-state budget exceeded")
            return null
        }
        stateCount++
        stateCells += cells
        val result = try {
            val flow = ReceiverFlow(key.frame.method, run.body.instructions, run.body.locations, run.frames,
                run.graph, run.body.effects, key.frame.context, key.initial, key.repeated) { index, before, repeated ->
                applySummary(key.frame, run, index, before, repeated)
            }
            if (flow.analyze()) flow else {
                incomplete(key.frame.method, "Contextual receiver-state fixed point exceeded")
                null
            }
        } catch (_: RuntimeException) {
            incomplete(key.frame.method, "Contextual receiver-state analysis failed")
            null
        }
        states[key] = result
        return result
    }

    private fun children(key: FrameKey, run: FrameRun, index: Int, before: Map<ObjectIdentity, ObjectStateCandidate>,
                         repeated: Boolean): Pair<List<StateKey>, Boolean> {
        val values = operands(run, index) ?: return emptyList<StateKey>() to true
        // Overflow might alias any tracked object. Opaque transfer invalidates it conservatively.
        if (values.any { it.reachableReferences().overflow }) return emptyList<StateKey>() to true
        val selection = callees(key, run.body, index, values)
        return selection.keys.map { callee ->
            val passed = capturedObjects(before, callee.parameters.values.flatMap { it.reachableReferences().identities })
            StateKey(callee, before.filterKeys { it in passed }, repeated)
        } to selection.unknown
    }

    private fun applySummary(key: FrameKey, run: FrameRun, index: Int,
                             before: Map<ObjectIdentity, ObjectStateCandidate>, repeated: Boolean): Map<ObjectIdentity, ObjectStateCandidate>? {
        val (children, unresolved) = children(key, run, index, before, repeated)
        var unknown = unresolved
        val alternatives = children.mapNotNull { child ->
            val summary = state(child)?.exitState()
            if (summary == null) { unknown = true; return@mapNotNull null }
            val returned = capturedObjects(summary, frame(child.frame)?.returned?.reachableReferences()?.identities.orEmpty())
            val result = before.toMutableMap()
            // Only argument objects and returned objects may cross this boundary.
            for (id in child.initial.keys) result[id] = summary[id] ?: child.initial.getValue(id).copy(invalidated = true)
            for (id in returned - child.initial.keys) {
                val value = summary[id] ?: continue
                val prior = before[id]
                result[id] = if (prior == null) value else joinObjectStates(prior, value.copy(repeated = true))
            }
            val invalidated = result.values.filter { it.invalidated && before[it.identity]?.invalidated != true }
                .mapTo(linkedSetOf()) { it.identity }
            invalidateObjects(result, invalidated)
            result.toMap()
        }.toMutableList()
        if (alternatives.isEmpty()) return null
        if (unknown) {
            // The opaque branch can mutate every passed identity. Keep known branches as
            // candidates, but join the invalidation rather than selecting a favorable body.
            val references = operands(run, index).orEmpty().map { it.reachableReferences() }
            val passed = if (references.any { it.overflow }) before.keys else references.flatMap { it.identities }.toSet()
            alternatives += before.toMutableMap().also { invalidateObjects(it, passed) }
        }
        return alternatives.reduce(::joinAlternatives)
    }

    private fun joinAlternatives(first: Map<ObjectIdentity, ObjectStateCandidate>, second: Map<ObjectIdentity, ObjectStateCandidate>) =
        (first.keys + second.keys).associateWith { identity ->
            val a = first[identity]; val b = second[identity]
            when { a == null -> requireNotNull(b); b == null -> a; else -> joinObjectStates(a, b) }
        }

    private fun collect(key: StateKey) {
        if (!materialized.add(key.frame.method to key.frame.context)) return
        val run = frame(key.frame) ?: return
        val flow = state(key)
        calls += asm.materialize(key.frame.method, run.body.sourceFile, run.body.matches,
            run.body.locations, run.frames, flow, run.body.environment, request.metadata, key.frame.context)
            .filter { it.methodEntryReachable == true }
        // Do not publish provisional summaries from ASM iterations. Follow only final operands.
        for (index in run.body.helpers.keys.sorted()) {
            val before = flow?.stateAt(index).orEmpty()
            val repeated = flow?.isRepeatedSite(index) ?: true
            if (run.frames[index] != null) children(key.frame, run, index, before, repeated).first.forEach(::collect)
        }
    }
}
