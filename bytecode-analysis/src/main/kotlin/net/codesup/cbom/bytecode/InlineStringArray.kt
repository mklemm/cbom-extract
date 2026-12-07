package net.codesup.cbom.bytecode

import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.Type
import org.objectweb.asm.tree.*

/** Recognize only a complete, straight-line inline `new String[]{...}` passed as the last
 * argument. No heap simulation, non-literal elements, aliases, jumps, or partial disclosure. */
internal object InlineStringArray {
    data class Literal(val nodeIndex: Int, val text: String)

    fun before(instructions: Array<AbstractInsnNode>, callIndex: Int, descriptor: String): List<Literal>? {
        if (Type.getArgumentTypes(descriptor).lastOrNull()?.descriptor != "[Ljava/lang/String;") return null
        var index = callIndex - 1
        val reversed = mutableListOf<Pair<Int, Literal>>()
        fun integer(node: AbstractInsnNode?): Int? = when (node) {
            is InsnNode -> node.opcode.takeIf { it in ICONST_0..ICONST_5 }?.minus(ICONST_0)
            is IntInsnNode -> node.operand.takeIf { node.opcode in setOf(BIPUSH, SIPUSH) }
            is LdcInsnNode -> node.cst as? Int
            else -> null
        }
        while (instructions.getOrNull(index)?.opcode == AASTORE) {
            if (reversed.size == 16) return null
            val literal = instructions.getOrNull(index - 1) as? LdcInsnNode ?: return null
            val text = (literal.cst as? String)?.takeIf { it.length <= Constant.MAX_STRING_LENGTH } ?: return null
            val elementIndex = integer(instructions.getOrNull(index - 2)) ?: return null
            if (instructions.getOrNull(index - 3)?.opcode != DUP) return null
            reversed += elementIndex to Literal(index - 1, text)
            index -= 4
        }
        val allocation = instructions.getOrNull(index) as? TypeInsnNode ?: return null
        if (allocation.opcode != ANEWARRAY || allocation.desc != "java/lang/String") return null
        val size = integer(instructions.getOrNull(index - 1)) ?: return null
        val elements = reversed.asReversed()
        if (size !in 1..16 || elements.size != size || elements.map { it.first } != (0 until size).toList()) return null
        return elements.map { it.second }
    }
}
