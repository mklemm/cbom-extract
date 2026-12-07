package net.codesup.cbom.bytecode

import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.Type
import org.objectweb.asm.tree.*

/** Prove common Java 8/Kotlin compiler-generated fluent concatenation chains are non-escaping.
 * No generic mutable-object or alias reasoning is performed. Any store, jump into the chain,
 * unfamiliar call, duplication or stack manipulation after construction rejects the pattern.
 */
internal class FreshStringBuilders(method: MethodNode) {
    val allocations = HashSet<AbstractInsnNode>()
    val appends = HashSet<AbstractInsnNode>()
    val conversions = HashSet<AbstractInsnNode>()

    init {
        val targets = HashSet<LabelNode>()
        for (instruction in method.instructions) when (instruction) {
            is JumpInsnNode -> targets.add(instruction.label)
            is TableSwitchInsnNode -> { targets.add(instruction.dflt); targets.addAll(instruction.labels) }
            is LookupSwitchInsnNode -> { targets.add(instruction.dflt); targets.addAll(instruction.labels) }
        }
        method.tryCatchBlocks.forEach { targets.add(it.handler) }
        val raw = method.instructions.toArray()
        for ((start, allocation) in raw.withIndex()) {
            if (allocation !is TypeInsnNode || allocation.opcode != NEW || allocation.desc != BUILDER) continue
            val real = ArrayList<AbstractInsnNode>()
            var depth = 0
            var constructed = false
            val appendChain = mutableListOf<AbstractInsnNode>()
            // A compiler-generated template is short. Limit work per candidate allocation.
            for (index in start + 1 until minOf(raw.size, start + MAX_CHAIN_INSTRUCTIONS)) {
                val instruction = raw[index]
                if (instruction is LabelNode && instruction in targets) break
                if (instruction.opcode < 0) continue
                real += instruction
                if (!constructed) {
                    if (real.size == 1) {
                        if (instruction.opcode != DUP) break
                        continue
                    }
                    if (instruction !is MethodInsnNode || instruction.opcode != INVOKESPECIAL || instruction.owner != BUILDER ||
                        instruction.name != "<init>" || instruction.desc != "()V") break
                    constructed = true
                    continue
                }
                if (instruction is MethodInsnNode && instruction.owner == BUILDER && instruction.opcode == INVOKEVIRTUAL) {
                    if (instruction.name == "append" && instruction.desc in appendDescriptors && depth == 1) {
                        appendChain += instruction
                        depth = 0
                        continue
                    }
                    if (instruction.name == "toString" && instruction.desc == "()Ljava/lang/String;" && depth == 0) {
                        allocations += allocation
                        appends += appendChain
                        conversions += instruction
                    }
                    break
                }
                val effect = stackEffect(instruction) ?: break
                if (depth < effect.first) break // never consume the tracked builder or stack below it
                depth = depth - effect.first + effect.second
            }
        }
    }

    private fun stackEffect(instruction: AbstractInsnNode): Pair<Int, Int>? = when (instruction) {
        is LdcInsnNode -> if (Constant.from(instruction.cst) != null) 0 to 1 else null
        is IntInsnNode -> if (instruction.opcode in setOf(BIPUSH, SIPUSH)) 0 to 1 else null
        is VarInsnNode -> if (instruction.opcode in ILOAD..ALOAD) 0 to 1 else null
        is FieldInsnNode -> when (instruction.opcode) { GETSTATIC -> 0 to 1; GETFIELD -> 1 to 1; else -> null }
        is MethodInsnNode -> if (ConstantOperations.supports(instruction)) {
            val inputs = Type.getArgumentTypes(instruction.desc).size + if (instruction.opcode == INVOKESTATIC) 0 else 1
            inputs to 1
        } else null
        is InvokeDynamicInsnNode -> if (ConstantOperations.supports(instruction)) Type.getArgumentTypes(instruction.desc).size to 1 else null
        is TypeInsnNode -> if (instruction.opcode == CHECKCAST) 1 to 1 else null
        is InsnNode -> when (instruction.opcode) {
            ACONST_NULL, in ICONST_M1..DCONST_1 -> 0 to 1
            INEG, LNEG, FNEG, DNEG, in I2L..I2S, ARRAYLENGTH -> 1 to 1
            in IADD..DREM, in ISHL..LXOR, in LCMP..DCMPG -> 2 to 1
            else -> null
        }
        else -> null
    }

    companion object {
        private const val BUILDER = "java/lang/StringBuilder"
        private const val MAX_CHAIN_INSTRUCTIONS = 256
        private val appendDescriptors = listOf("Z", "C", "I", "J", "F", "D", "Ljava/lang/String;", "Ljava/lang/Object;")
            .mapTo(HashSet()) { "($it)Ljava/lang/StringBuilder;" }
    }
}
