package net.codesup.cbom.bytecode

import net.codesup.cbom.analysis.ArgumentOrigin
import net.codesup.cbom.analysis.AnalysisContext
import net.codesup.cbom.analysis.MethodSignature
import net.codesup.cbom.analysis.FormalParameterName
import net.codesup.cbom.analysis.ParameterNameSource
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.MethodNode

/** Use only actual declaration/debug metadata. Never guess a local name from a literal. */
internal class MethodDebugInfo(val signature: MethodSignature, private val method: MethodNode, val context: AnalysisContext? = null) {
    private val indices = method.instructions.toArray().mapIndexed { index, node -> node to index }.toMap()
    private val firstInstruction = method.instructions.toArray().indexOfFirst { it.opcode >= 0 }
    private val realIndices = buildMap {
        var index = 0
        for (instruction in method.instructions) {
            put(instruction, index)
            if (instruction.opcode >= 0) index++
        }
    }
    private val argumentTypes = Type.getArgumentTypes(method.desc)
    private val localsBySlot = method.localVariables.orEmpty().groupBy { it.index }
    private val slots = buildList {
        var slot = if (method.access and Opcodes.ACC_STATIC != 0) 0 else 1
        for (type in argumentTypes) {
            add(slot)
            slot += type.size
        }
    }

    val parameterNames: List<FormalParameterName?> = argumentTypes.mapIndexed { index, type ->
        val parameter = method.parameters?.takeIf { it.size == argumentTypes.size }?.get(index)
        validName(parameter?.name)?.let { FormalParameterName(it, ParameterNameSource.METHOD_PARAMETERS) }
            ?: localName(slots[index], firstInstruction, type.descriptor)?.let {
                FormalParameterName(it, ParameterNameSource.LOCAL_VARIABLE_TABLE)
            }
    }

    fun parameterOrigin(slot: Int): ArgumentOrigin.CallerParameter? {
        val index = slots.indexOf(slot)
        return if (index >= 0) ArgumentOrigin.CallerParameter(signature, index, parameterNames[index], context) else null
    }

    fun localOrigin(instruction: AbstractInsnNode, slot: Int): ArgumentOrigin.LocalVariable =
        ArgumentOrigin.LocalVariable(signature, slot, localName(slot, indices[instruction] ?: -1), context)

    fun instructionIndex(instruction: AbstractInsnNode): Int = realIndices[instruction] ?: -1

    private fun localName(slot: Int, at: Int, descriptor: String? = null): String? {
        if (at < 0) return null
        val names = localsBySlot[slot].orEmpty().filter { local ->
            (descriptor == null || local.desc == descriptor) &&
                (indices[local.start] ?: Int.MAX_VALUE) <= at && at < (indices[local.end] ?: -1)
        }.mapNotNull { validName(it.name) }.distinct()
        return names.singleOrNull()
    }

    private fun validName(name: String?): String? = name?.takeIf {
        it.isNotEmpty() && it.length <= 160 && Character.isJavaIdentifierStart(it[0]) &&
            it.drop(1).all { char -> Character.isJavaIdentifierPart(char) && !Character.isIdentifierIgnorable(char) }
    }
}
