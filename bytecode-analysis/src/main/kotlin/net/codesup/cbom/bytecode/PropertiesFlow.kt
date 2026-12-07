package net.codesup.cbom.bytecode

import net.codesup.cbom.analysis.*
import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.Type
import org.objectweb.asm.tree.*
import org.objectweb.asm.tree.analysis.Frame

/**
 * Prove a restricted mutable Properties protocol in a separate control-flow pass:
 * fresh local allocation -> empty constructor -> one successful load from a fresh,
 * literal classpath resource stream -> read. Escapes, mutation, ambiguous aliases,
 * exceptional loads, joins with missing state and repeated allocations kill the proof.
 */
internal class PropertiesFlow(
    private val method: MethodNode,
    private val debug: MethodDebugInfo,
    private val frames: Array<Frame<PropagatedValue>?>,
    private val graph: FlowAnalyzer,
    private val lookup: ClassBytecodeLookup,
) {
    private val instructions = method.instructions.toArray()
    private sealed interface Tracked {
        data object Uninitialized : Tracked
        data object Empty : Tracked
        data class Stream(val name: String) : Tracked
        data class Loaded(val name: String) : Tracked
    }
    private val states = arrayOfNulls<Map<ObjectIdentity, Tracked>>(instructions.size)
    private val loopSites = BooleanArray(instructions.size).apply {
        val intervals = IntArray(size + 1)
        for (edges in listOf(graph.normal, graph.exceptional)) for ((from, targets) in edges)
            for (to in targets) if (to <= from) { intervals[to]++; intervals[from + 1]-- }
        var depth = 0
        for (i in indices) { depth += intervals[i]; this[i] = depth > 0 }
    }

    fun analyze(): Map<MethodInsnNode, String> {
        val queue = ArrayDeque<Int>()
        val queued = BooleanArray(instructions.size)
        fun enqueue(index: Int, state: Map<ObjectIdentity, Tracked>) {
            if (frames[index] == null) return
            // Only definite, equal states survive a control-flow join.
            val joined = states[index]?.filter { (id, value) -> state[id] == value } ?: state
            if (joined != states[index]) {
                if (joined.size > 64) throw BudgetExceeded()
                states[index] = joined
                if (!queued[index]) { queued[index] = true; queue.addLast(index) }
            }
        }
        if (instructions.isEmpty()) return emptyMap()
        return try {
            enqueue(0, emptyMap())
            var work = 0
            while (queue.isNotEmpty()) {
                if (++work > 30_000) throw BudgetExceeded()
                val index = queue.removeFirst()
                queued[index] = false
                val before = states[index] ?: continue
                val after = transfer(index, before, false)
                graph.normal[index].orEmpty().forEach { enqueue(it, after) }
                if (graph.exceptional[index].orEmpty().isNotEmpty()) {
                    val exceptional = transfer(index, before, true)
                    graph.exceptional[index].orEmpty().forEach { enqueue(it, exceptional) }
                }
            }
            instructions.mapIndexedNotNull { index, instruction ->
                val call = instruction as? MethodInsnNode ?: return@mapIndexedNotNull null
                if (!call.isPropertyRead()) return@mapIndexedNotNull null
                val receiver = definite(stack(index, Type.getArgumentTypes(call.desc).size))
                val loaded = states[index]?.get(receiver) as? Tracked.Loaded ?: return@mapIndexedNotNull null
                call to loaded.name
            }.toMap()
        } catch (_: BudgetExceeded) { emptyMap() }
    }

    private fun stack(index: Int, fromTop: Int): PropagatedValue? {
        val frame = frames[index] ?: return null
        val slot = frame.stackSize - 1 - fromTop
        return if (slot >= 0) frame.getStack(slot) else null
    }

    private fun definite(value: PropagatedValue?): ObjectIdentity? =
        value?.references?.takeUnless { it.unknown || it.overflow }?.identities?.singleOrNull()

    private fun identity(index: Int, kind: ObjectIdentityKind) =
        ObjectIdentity(debug.signature, debug.instructionIndex(instructions[index]), kind, debug.context)

    private fun resourceName(index: Int): String? {
        val call = instructions[index] as MethodInsnNode
        val path = stack(index, 0).provenString() ?: return null
        if (call.owner == "java/lang/ClassLoader") {
            if (call.opcode != INVOKESTATIC && stack(index, 1)?.takeUnless { it.configurationDependent }
                    ?.constants?.singleOrNull() != Constant.ClassLoaderReference) return null
            return path.takeIf { !it.startsWith('/') && it.endsWith(".properties") && it.length <= 512 }
        }
        val classValue = stack(index, 1)?.takeUnless { it.configurationDependent }?.constants?.singleOrNull() as? Constant.ClassLiteral
            ?: return null
        if (!lookup.isClasspathClass(classValue.owner)) return null
        val name = if (path.startsWith('/')) path.substring(1) else {
            val pkg = classValue.owner.substringBeforeLast('/', "")
            if (pkg.isEmpty()) path else "$pkg/$path"
        }
        return name.takeIf { it.endsWith(".properties") && it.length <= 512 }
    }

    private fun transfer(index: Int, before: Map<ObjectIdentity, Tracked>, exceptional: Boolean): Map<ObjectIdentity, Tracked> {
        val instruction = instructions[index]
        val state = before.toMutableMap()
        fun invalidate(value: PropagatedValue?) {
            val refs = value?.references ?: return
            if (refs.overflow) state.clear() else refs.identities.forEach { state.remove(it) }
        }
        if (instruction is TypeInsnNode && instruction.opcode == NEW && instruction.desc == PROPERTIES &&
            !exceptional && !loopSites[index]) state[identity(index, ObjectIdentityKind.ALLOCATION)] = Tracked.Uninitialized
        if (instruction is MethodInsnNode) {
            val argCount = Type.getArgumentTypes(instruction.desc).size
            val receiver = if (instruction.opcode == INVOKESTATIC) null else stack(index, argCount)
            val id = definite(receiver)
            when {
                instruction.isResourceStream() && !exceptional && !loopSites[index] -> {
                    resourceName(index)?.let { state[identity(index, ObjectIdentityKind.FACTORY_RESULT)] = Tracked.Stream(it) }
                }
                instruction.owner == PROPERTIES && instruction.opcode == INVOKESPECIAL && instruction.name == "<init>" &&
                    instruction.desc == "()V" && id != null && state[id] == Tracked.Uninitialized && !exceptional ->
                    state[id] = Tracked.Empty
                instruction.owner == PROPERTIES && instruction.opcode == INVOKEVIRTUAL && instruction.name == "load" &&
                    instruction.desc == "(Ljava/io/InputStream;)V" -> {
                    val stream = definite(stack(index, 0))
                    val loaded = state[stream] as? Tracked.Stream
                    if (!exceptional && id != null && state[id] == Tracked.Empty && loaded != null)
                        state[id] = Tracked.Loaded(loaded.name)
                    else invalidate(receiver)
                    invalidate(stack(index, 0))
                }
                instruction.isPropertyRead() -> Unit
                else -> {
                    invalidate(receiver)
                    for (arg in 0 until argCount) invalidate(stack(index, arg))
                }
            }
        } else if (instruction is InvokeDynamicInsnNode) {
            for (arg in Type.getArgumentTypes(instruction.desc).indices) invalidate(stack(index, arg))
        } else when (instruction.opcode) {
            PUTSTATIC, AASTORE, ARETURN, ATHROW -> invalidate(stack(index, 0))
            PUTFIELD -> { invalidate(stack(index, 0)); invalidate(stack(index, 1)) }
        }
        return state
    }

    private class BudgetExceeded : RuntimeException()

    companion object {
        fun applicable(method: MethodNode, lookup: ClassBytecodeLookup): Boolean = lookup.configuration.active &&
            method.instructions.any { it is MethodInsnNode && it.isPropertyRead() } &&
            method.instructions.any { it is MethodInsnNode && it.isResourceStream() }

        fun prepare(method: MethodNode, debug: MethodDebugInfo, fields: (FieldSignature) -> FieldKnowledge,
                    lookup: ClassBytecodeLookup, effects: Map<AbstractInsnNode, CallEffect>,
                    parameters: Map<Int, PropagatedValue> = emptyMap()): Map<MethodInsnNode, String> {
            if (!applicable(method, lookup)) return emptyMap()
            return try {
                val interpreter = ConstantInterpreter(debug, fields, FreshStringBuilders(method), effects,
                    parameters, configuration = lookup)
                val graph = FlowAnalyzer(interpreter).apply { setComputeLimits(64 * 1024 * 1024, 2_000_000L) }
                val frames = graph.analyze(debug.signature.owner, method)
                PropertiesFlow(method, debug, frames, graph, lookup).analyze()
            } catch (_: Exception) { emptyMap() }
        }
    }
}
