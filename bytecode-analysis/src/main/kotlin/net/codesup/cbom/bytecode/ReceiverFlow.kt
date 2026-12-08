package net.codesup.cbom.bytecode

import net.codesup.cbom.analysis.*
import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.Type
import org.objectweb.asm.tree.*
import org.objectweb.asm.tree.analysis.Analyzer
import org.objectweb.asm.tree.analysis.Frame

/** Reuse ASM's validated normal and exceptional control-flow edges. */
internal interface ControlFlowGraph {
    val normal: Map<Int, Set<Int>>
    val exceptional: Map<Int, Set<Int>>
}

internal class FlowAnalyzer(interpreter: ConstantInterpreter) : Analyzer<PropagatedValue>(interpreter), ControlFlowGraph {
    override val normal = mutableMapOf<Int, MutableSet<Int>>()
    override val exceptional = mutableMapOf<Int, MutableSet<Int>>()
    override fun newControlFlowEdge(insnIndex: Int, successorIndex: Int) {
        normal.getOrPut(insnIndex) { linkedSetOf() }.add(successorIndex)
    }

    override fun newControlFlowExceptionEdge(insnIndex: Int, successorIndex: Int): Boolean {
        exceptional.getOrPut(insnIndex) { linkedSetOf() }.add(successorIndex)
        return true
    }
}

/** Second, bounded forward pass using the reference identities already inferred in ASM frames. */
internal class ReceiverFlow(
    private val caller: MethodSignature,
    private val instructions: Array<AbstractInsnNode>,
    private val locations: Array<Pair<Int, Int?>>,
    private val frames: Array<Frame<PropagatedValue>?>,
    private val graph: ControlFlowGraph,
    private val effects: Map<AbstractInsnNode, CallEffect>,
    private val context: AnalysisContext? = null,
    private val initialObjects: Map<ObjectIdentity, ObjectStateCandidate> = emptyMap(),
    private val repeatedContext: Boolean = false,
    /** A proven normal-return summary of a resolved helper; null means opaque side effects. */
    private val helperState: ((Int, Map<ObjectIdentity, ObjectStateCandidate>, Boolean) -> Map<ObjectIdentity, ObjectStateCandidate>?)? = null,
) {
    private data class State(val objects: Map<ObjectIdentity, ObjectStateCandidate> = emptyMap())
    private val states = arrayOfNulls<State>(instructions.size)
    // Any site contained in a backwards edge interval may be visited multiple times.
    // This deliberately overapproximates cycles, including exceptional cycles.
    private val loopSites = BooleanArray(instructions.size).apply {
        val intervals = IntArray(size + 1)
        for (edges in listOf(graph.normal, graph.exceptional)) for ((from, targets) in edges)
            for (to in targets) if (to <= from) { intervals[to]++; intervals[from + 1]-- }
        var depth = 0
        for (i in indices) { depth += intervals[i]; this[i] = depth > 0 }
    }

    fun analyze(): Boolean {
        if (instructions.isEmpty()) return true
        val queue = ArrayDeque<Int>()
        val queued = BooleanArray(instructions.size)
        fun enqueue(index: Int, state: State) {
            if (frames[index] == null) return
            val joined = states[index]?.let { join(it, state) } ?: state
            if (joined.objects.size > 128) throw BudgetExceeded()
            if (states[index] != joined) {
                states[index] = joined
                if (!queued[index]) { queued[index] = true; queue.addLast(index) }
            }
        }
        return try {
            val parameterIds = frames[0]?.let { entry ->
                (0 until entry.locals).flatMap { entry.getLocal(it).references.identities }
            }.orEmpty().filterTo(linkedSetOf()) { it.kind == ObjectIdentityKind.MUTABLE_PARAMETER &&
                it.caller == caller && it.context == context }
            // Independent entry parameters may expose the same mutable representation.
            val parameters = parameterIds.associateWith { ObjectStateCandidate(it, ABSENT, emptyMap(),
                capturedInputs = parameterIds - it) }
            enqueue(0, State(parameters + initialObjects))
            var work = 0
            while (queue.isNotEmpty()) {
                if (++work > 50_000) throw BudgetExceeded()
                val index = queue.removeFirst()
                queued[index] = false
                val before = states[index] ?: continue
                val after = transfer(index, before, false)
                for (successor in graph.normal[index].orEmpty()) enqueue(successor, after)
                if (graph.exceptional[index].orEmpty().isNotEmpty()) {
                    val exceptional = transfer(index, before, true)
                    for (successor in graph.exceptional[index].orEmpty()) enqueue(successor, exceptional)
                }
            }
            true
        } catch (_: BudgetExceeded) {
            states.fill(null)
            false
        }
    }

    fun snapshot(index: Int, value: PropagatedValue?): ObjectStateEvidence? {
        if (value == null || !value.shape.isReference) return null
        return snapshot(index, value.references)
    }

    fun orderedSnapshot(index: Int, argument: Int, value: PropagatedValue?): List<ObjectStateEvidence>? {
        val ordered = effects[instructions[index]]?.resultProvenance?.orderedArguments.orEmpty()
        return if (argument in ordered) value?.orderedElements?.map { snapshot(index, it) } else null
    }

    private fun snapshot(index: Int, refs: ObjectReferences, includeRetained: Boolean = false): ObjectStateEvidence {
        val state = states[index]
        fun states(ids: Collection<ObjectIdentity>) = ids.mapNotNull { id ->
            state?.objects?.get(id)?.let { it.copy(capturedInputs = emptySet()) }
        }.sortedWith(compareBy({ it.identity.caller.toString() }, { it.identity.instructionIndex }, { it.identity.context.toString() }))
        val candidates = states(refs.identities)
        val retained = if (includeRetained && state != null) {
            val inputs = capturedObjects(state.objects, refs.identities) - refs.identities
            if (inputs.size <= 32) states(inputs) else emptyList()
        } else emptyList()
        return ObjectStateEvidence(candidates, refs.unknown || state == null || candidates.size != refs.identities.size, retained)
    }

    fun receiver(index: Int, argumentCount: Int): ObjectStateEvidence? = stack(index, argumentCount)
        ?.takeIf { it.shape.isReference }?.let {
            snapshot(index, it.references, effects[instructions[index]]?.snapshotRetainedInputs == true)
        }

    fun stateAt(index: Int): Map<ObjectIdentity, ObjectStateCandidate>? = states[index]?.objects

    fun isRepeatedSite(index: Int) = repeatedContext || loopSites[index]

    /** Pre-return state at all possible normal exits. Throwing paths are not normal summaries. */
    fun exitState(): Map<ObjectIdentity, ObjectStateCandidate>? =
        instructions.indices.filter { instructions[it].opcode in IRETURN..RETURN }
            .mapNotNull { states[it] }.reduceOrNull(::join)?.objects

    fun produced(index: Int): ObjectIdentity? {
        if (states[index] == null) return null
        val insn = instructions[index] as? MethodInsnNode ?: return null
        val effect = effects[insn] ?: return null
        effect.resultKind?.let { return identity(index, it) }
        if (effect.receiver != ReceiverEffect.INITIALIZE) return null
        val refs = stack(index, Type.getArgumentTypes(insn.desc).size)?.references ?: return null
        return refs.identities.singleOrNull()?.takeUnless { refs.unknown }
    }

    private fun stack(index: Int, fromTop: Int): PropagatedValue? {
        val frame = frames[index] ?: return null
        val slot = frame.stackSize - 1 - fromTop
        return if (slot >= 0) frame.getStack(slot) else null
    }

    private fun identity(index: Int, kind: ObjectIdentityKind) = ObjectIdentity(caller, locations[index].first, kind, context)

    private fun event(index: Int): ReachingCalls {
        val ordinal = locations[index].first
        val site = context?.let { ContextualCallSite(PhysicalCallSite(caller, ordinal), it) }
        return ReachingCalls(setOf(ordinal), sites = setOfNotNull(site))
    }

    private fun transfer(index: Int, before: State, exceptional: Boolean): State {
        val insn = instructions[index]
        val objects = before.objects.toMutableMap()
        fun invalidate(value: PropagatedValue?) {
            val refs = value?.reachableReferences() ?: return
            invalidateObjects(objects, if (refs.overflow) objects.keys.toSet() else refs.identities)
        }
        fun allocate(kind: ObjectIdentityKind, creation: ReachingCalls, inputs: ObjectReferences = ObjectReferences()) {
            val id = identity(index, kind)
            val next = ObjectStateCandidate(id, creation, emptyMap(), repeated = isRepeatedSite(index),
                invalidated = inputs.overflow || inputs.identities.any { objects[it]?.invalidated == true },
                capturedInputs = inputs.identities)
            objects[id] = if (next.repeated) objects[id]?.let { joinObjectStates(it, next) } ?: next else next
        }
        if (insn.opcode == NEW && !exceptional) allocate(ObjectIdentityKind.ALLOCATION, ReachingCalls(mayBeAbsent = true))
        if (insn is MethodInsnNode) {
            if (insn.isFixedListFactory()) return before
            val effect = effects[insn] ?: CallEffect.UNKNOWN
            // Exceptional exits may have partially changed arguments; keep the existing
            // conservative invalidation rather than applying a normal-return summary.
            if (!exceptional && effect == CallEffect.UNKNOWN)
                helperState?.invoke(index, before.objects, isRepeatedSite(index))?.let { return State(it) }
            val count = Type.getArgumentTypes(insn.desc).size
            val receiver = if (insn.opcode == INVOKESTATIC) null else stack(index, count)
            for (arg in 0 until count) if (arg !in effect.borrowedArguments) invalidate(stack(index, count - 1 - arg))
            val refs = receiver?.references
            if (exceptional || effect.receiver == ReceiverEffect.UNKNOWN) invalidate(receiver)
            else if (refs != null && (effect.receiver in setOf(ReceiverEffect.INITIALIZE, ReceiverEffect.CONFIGURE, ReceiverEffect.APPEND) ||
                    effect.capturedArguments.isNotEmpty())) {
                if (refs.overflow) invalidate(receiver)
                val captured = effect.capturedArguments.fold(ObjectReferences()) { inputs, arg ->
                    inputs.merge(stack(index, count - 1 - arg)?.reachableReferences() ?: ObjectReferences(), MAX_CAPTURED_REFERENCES)
                }
                if (refs.identities.isEmpty() || refs.unknown) invalidateObjects(objects, captured.identities)
                for (id in refs.identities) {
                    val prior = objects[id] ?: continue
                    val definite = refs.identities.size == 1 && !refs.unknown && !prior.repeated
                    val event = event(index)
                    val updated = when (effect.receiver) {
                        ReceiverEffect.INITIALIZE -> prior.copy(creation = if (definite) event else joinCalls(prior.creation, event))
                        ReceiverEffect.CONFIGURE -> {
                            val slot = requireNotNull(effect.configurationSlot)
                            val config = if (definite) event else joinCalls(prior.configuration[slot] ?: ABSENT, event)
                            prior.copy(configuration = prior.configuration + (slot to config))
                        }
                        ReceiverEffect.APPEND -> {
                            val slot = requireNotNull(effect.configurationSlot)
                            val size = prior.additions(slot)?.size
                            val position = size?.takeIf { definite && !isRepeatedSite(index) && it < 16 }?.toString() ?: "*"
                            prior.copy(configuration = prior.configuration + ("$slot/$position" to event))
                        }
                        else -> prior
                    }
                    objects[id] = updated.copy(capturedInputs = updated.capturedInputs + captured.identities,
                        invalidated = updated.invalidated || captured.overflow || captured.identities.any { objects[it]?.invalidated == true })
                }
            }
            if (effect.invalidateDependents && refs != null) {
                invalidateObjects(objects, objects.values.filter { it.capturedInputs.any(refs.identities::contains) }
                    .mapTo(linkedSetOf()) { it.identity })
            }
            val resultKind = effect.resultKind
            if (resultKind != null && !exceptional) {
                val provenance = effect.resultProvenance
                var inputs = if (provenance?.receiver == true) receiver?.reachableReferences() ?: ObjectReferences() else ObjectReferences()
                for (arg in provenance?.arguments.orEmpty()) {
                    val refs = stack(index, count - 1 - arg)?.reachableReferences() ?: continue
                    inputs = inputs.merge(refs, MAX_CAPTURED_REFERENCES)
                }
                allocate(resultKind, event(index), inputs)
            }
        } else if (insn is InvokeDynamicInsnNode) {
            for (arg in Type.getArgumentTypes(insn.desc).indices) invalidate(stack(index, arg))
        } else when (insn.opcode) {
            PUTSTATIC, AASTORE -> invalidate(stack(index, 0))
            PUTFIELD -> { invalidate(stack(index, 0)); invalidate(stack(index, 1)) }
            ARETURN, ATHROW -> invalidate(stack(index, 0))
        }
        return State(objects)
    }

    private fun join(a: State, b: State): State = State((a.objects.keys + b.objects.keys).associateWith { identity ->
        val first = a.objects[identity]
        val second = b.objects[identity]
        if (first == null) requireNotNull(second) else if (second == null) first else joinObjectStates(first, second)
    })

    private class BudgetExceeded : RuntimeException()
    private companion object { val ABSENT = ReachingCalls(mayBeAbsent = true) }
}

internal fun joinObjectStates(a: ObjectStateCandidate, b: ObjectStateCandidate) = a.copy(
    creation = joinCalls(a.creation, b.creation),
    configuration = (a.configuration.keys + b.configuration.keys).associateWith {
        joinCalls(a.configuration[it] ?: ReachingCalls(mayBeAbsent = true), b.configuration[it] ?: ReachingCalls(mayBeAbsent = true))
    },
    repeated = a.repeated || b.repeated,
    invalidated = a.invalidated || b.invalidated,
    capturedInputs = a.capturedInputs + b.capturedInputs,
)

/** Escaping a composed result can expose its components, and escaping a component can
 * invalidate any result that depends on its configuration. */
internal fun invalidateObjects(objects: MutableMap<ObjectIdentity, ObjectStateCandidate>, ids: Set<ObjectIdentity>) {
    if (ids.isEmpty()) return
    val affected = ids.toMutableSet()
    var changed: Boolean
    do {
        val previous = affected.size
        for ((id, candidate) in objects) {
            if (id in affected) affected.addAll(candidate.capturedInputs)
            else if (candidate.capturedInputs.any { it in affected }) affected.add(id)
        }
        changed = affected.size != previous
    } while (changed)
    for (id in affected) objects[id]?.let { if (!it.invalidated) objects[id] = it.copy(invalidated = true) }
}

internal fun capturedObjects(objects: Map<ObjectIdentity, ObjectStateCandidate>, roots: Collection<ObjectIdentity>): Set<ObjectIdentity> {
    val visited = roots.toMutableSet()
    val pending = ArrayDeque(visited)
    while (pending.isNotEmpty()) for (input in objects[pending.removeFirst()]?.capturedInputs.orEmpty()) {
        if (visited.add(input)) pending.addLast(input)
    }
    return visited
}

private fun joinCalls(a: ReachingCalls, b: ReachingCalls): ReachingCalls {
    val candidates = a.instructionIndices + b.instructionIndices
    val sites = a.sites + b.sites
    return if (a.truncated || b.truncated || candidates.size > 16 || sites.size > 16)
        ReachingCalls(mayBeAbsent = a.mayBeAbsent || b.mayBeAbsent, truncated = true)
    else ReachingCalls(candidates, a.mayBeAbsent || b.mayBeAbsent, sites = sites)
}
