package net.codesup.cbom.bytecode

import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.Type
import org.objectweb.asm.tree.*
import org.objectweb.asm.tree.analysis.Frame

internal class ContextualFlowLimitException(message: String) : RuntimeException(message)

/** Contextual value propagation using ASM's instruction execution and frame joins. Only a
 * branch whose outcome follows from every non-conditional abstract operand is pruned.
 * Exceptional paths remain conservative. The original bytecode and ordinals are untouched. */
internal class PrunedFrameAnalyzer(private val interpreter: ConstantInterpreter) : ControlFlowGraph {
    override val normal = linkedMapOf<Int, MutableSet<Int>>()
    override val exceptional = linkedMapOf<Int, MutableSet<Int>>()

    fun analyze(owner: String, method: MethodNode): Array<Frame<PropagatedValue>?> {
        val instructions = method.instructions.toArray()
        val indices = instructions.mapIndexed { index, node -> node to index }.toMap()
        val frames = arrayOfNulls<Frame<PropagatedValue>>(instructions.size)
        val handlers = arrayOfNulls<MutableList<TryCatchBlockNode>>(instructions.size)
        var handlerEdges = 0L
        for (handler in method.tryCatchBlocks.orEmpty()) {
            val start = indices.getValue(handler.start)
            val end = indices.getValue(handler.end)
            require(start <= end)
            handlerEdges += end - start
            if (handlerEdges > 200_000) throw ContextualFlowLimitException("Contextual exception-edge budget exceeded")
            for (index in start until end) {
                val list = handlers[index] ?: mutableListOf<TryCatchBlockNode>().also { handlers[index] = it }
                list += handler
            }
        }
        val entry = Frame<PropagatedValue>(method.maxLocals, method.maxStack)
        val instance = method.access and ACC_STATIC == 0
        var slot = 0
        if (instance) { entry.setLocal(slot, interpreter.newParameterValue(true, slot, Type.getObjectType(owner))); slot++ }
        for (type in Type.getArgumentTypes(method.desc)) {
            entry.setLocal(slot, interpreter.newParameterValue(instance, slot, type))
            slot++
            if (type.size == 2) { entry.setLocal(slot, interpreter.newEmptyValue(slot)); slot++ }
        }
        while (slot < method.maxLocals) { entry.setLocal(slot, interpreter.newEmptyValue(slot)); slot++ }
        entry.setReturn(interpreter.newReturnTypeValue(Type.getReturnType(method.desc)))

        val queue = ArrayDeque<Int>()
        val queued = BooleanArray(instructions.size)
        fun enqueue(index: Int, incoming: Frame<PropagatedValue>) {
            require(index in instructions.indices) { "Invalid contextual successor" }
            val existing = frames[index]
            val changed = if (existing == null) {
                frames[index] = Frame(incoming); true
            } else existing.merge(incoming, interpreter)
            if (changed && !queued[index]) { queued[index] = true; queue.addLast(index) }
        }
        enqueue(0, entry)
        val width = method.maxLocals.toLong() + method.maxStack + 1
        var work = 0L
        while (queue.isNotEmpty()) {
            val index = queue.removeFirst()
            queued[index] = false
            val before = requireNotNull(frames[index])
            val insn = instructions[index]
            // Charge frame copies, joins and exceptional paths even on revisits.
            val targets = successors(index, insn, before, indices)
            work += width * (1 + targets.size + 2 * handlers[index].orEmpty().size)
            if (work > 4_000_000L) throw ContextualFlowLimitException("Contextual branch-flow work budget exceeded")
            val after = Frame(before)
            if (insn.opcode >= 0) after.execute(insn, interpreter)
            for (target in targets) {
                normal.getOrPut(index) { linkedSetOf() }.add(target)
                enqueue(target, after)
            }
            // A thrown instruction can have partially completed effects. Retain both local
            // frames, clear their stacks, and seed a fresh unknown exception reference.
            for (handler in handlers[index].orEmpty()) {
                val target = indices.getValue(handler.handler)
                val catchType = Type.getObjectType(handler.type ?: "java/lang/Throwable")
                exceptional.getOrPut(index) { linkedSetOf() }.add(target)
                for (source in listOf(before, after)) {
                    val caught = Frame(source)
                    caught.clearStack()
                    caught.push(interpreter.newExceptionValue(handler, caught, catchType))
                    enqueue(target, caught)
                }
            }
        }
        return frames
    }

    private fun successors(index: Int, instruction: AbstractInsnNode, frame: Frame<PropagatedValue>,
                           indices: Map<AbstractInsnNode, Int>): Set<Int> = when (instruction) {
        is JumpInsnNode -> {
            val target = indices.getValue(instruction.label)
            if (instruction.opcode == GOTO) setOf(target)
            else when (branch(instruction.opcode, frame)) {
                true -> setOf(target)
                false -> setOf(index + 1)
                null -> setOf(index + 1, target)
            }
        }
        is TableSwitchInsnNode -> {
            val values = ints(frame.getStack(frame.stackSize - 1))
            (if (values == null) instruction.labels + instruction.dflt else values.map { value ->
                if (value in instruction.min..instruction.max) instruction.labels[value - instruction.min] else instruction.dflt
            }).mapTo(linkedSetOf(), indices::getValue)
        }
        is LookupSwitchInsnNode -> {
            val values = ints(frame.getStack(frame.stackSize - 1))
            (if (values == null) instruction.labels + instruction.dflt else values.map { value ->
                val key = instruction.keys.indexOf(value)
                if (key >= 0) instruction.labels[key] else instruction.dflt
            }).mapTo(linkedSetOf(), indices::getValue)
        }
        else -> if (instruction.opcode == ATHROW || instruction.opcode in IRETURN..RETURN) emptySet() else setOf(index + 1)
    }

    private fun ints(value: PropagatedValue): Set<Int>? {
        if (value.configurationDependent) return null
        val constants = value.constants?.takeIf { it.isNotEmpty() } ?: return null
        return constants.mapTo(linkedSetOf()) { (it as? Constant.IntValue)?.value ?: return null }
    }

    private fun nullness(value: PropagatedValue): Boolean? {
        if (value.configurationDependent) return null
        if (value.constants == setOf(Constant.NullValue)) return true
        val refs = value.references
        if (!refs.unknown && !refs.overflow && refs.identities.isNotEmpty() && refs.identities.all { it in refs.allocatedTypes }) return false
        return null
    }

    private fun branch(opcode: Int, frame: Frame<PropagatedValue>): Boolean? {
        val top = frame.getStack(frame.stackSize - 1)
        if (opcode in IFEQ..IFLE) return ints(top)?.map { a -> compare(opcode, a, 0) }?.toSet()?.singleOrNull()
        if (opcode in IF_ICMPEQ..IF_ICMPLE) {
            val right = ints(top) ?: return null
            val left = ints(frame.getStack(frame.stackSize - 2)) ?: return null
            return left.flatMap { a -> right.map { b -> compare(opcode - IF_ICMPEQ + IFEQ, a, b) } }.toSet().singleOrNull()
        }
        if (opcode == IFNULL || opcode == IFNONNULL) return nullness(top)?.let { if (opcode == IFNULL) it else !it }
        if (opcode == IF_ACMPEQ || opcode == IF_ACMPNE) {
            val a = nullness(frame.getStack(frame.stackSize - 2)) ?: return null
            val b = nullness(top) ?: return null
            // Both null, or exactly one null; two non-null allocation-site identities do not
            // prove reference equality because a site can execute repeatedly.
            if (!a && !b) return null
            return if (opcode == IF_ACMPEQ) a == b else a != b
        }
        return null
    }

    private fun compare(opcode: Int, a: Int, b: Int): Boolean = when (opcode) {
        IFEQ -> a == b; IFNE -> a != b; IFLT -> a < b; IFGE -> a >= b; IFGT -> a > b; IFLE -> a <= b
        else -> error("Unsupported integer branch")
    }
}
