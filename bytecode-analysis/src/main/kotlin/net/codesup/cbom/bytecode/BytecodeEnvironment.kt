package net.codesup.cbom.bytecode

import net.codesup.cbom.analysis.*
import org.objectweb.asm.ClassReader
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.tree.*
import org.objectweb.asm.tree.analysis.Analyzer
import org.objectweb.asm.tree.analysis.AnalyzerException

/** Local, bounded classfile metadata lookup; field values are never exported directly. */
internal class BytecodeEnvironment(
    private val currentOwner: String,
    private val currentBytes: ByteArray,
    private val lookup: ClassBytecodeLookup,
) {
    private data class DeclaredField(val owner: String, val node: FieldNode) {
        val signature get() = FieldSignature(owner, node.name, node.desc)
    }

    private val declarations = HashMap<String, ClassNode?>()
    private val initializers = HashMap<String, MethodNode?>()
    private val summaries = HashMap<String, Map<FieldSignature, Constant>>()
    private val fields = HashMap<Pair<FieldSignature, Boolean>, FieldKnowledge>()
    private val names = HashMap<MethodSignature, List<FormalParameterName?>>()

    fun parameterNames(match: ApiMatch): List<FormalParameterName?> {
        val signature = match.declaration
        val indexed = match.parameterNames
        if (indexed.isNotEmpty() && indexed.all { it != null }) return indexed
        val debug = names[signature] ?: run {
            val extracted = readMethod(signature)?.let { MethodDebugInfo(signature, it).parameterNames }.orEmpty()
            if (names.size < MAX_METHOD_NAMES) names[signature] = extracted
            extracted
        }
        val count = maxOf(indexed.size, debug.size)
        return List(count) { index -> indexed.getOrNull(index) ?: debug.getOrNull(index) }
    }

    fun field(signature: FieldSignature, allowInitializer: Boolean): FieldKnowledge {
        val key = signature to allowInitializer
        fields[key]?.let { return it }
        val declaration = resolve(signature, HashSet())
        val result = if (declaration == null) {
            FieldKnowledge(signature, FieldOriginKind.UNRESOLVED_VALUE)
        } else {
            val actual = declaration.signature
            val access = declaration.node.access
            if (access and (ACC_STATIC or ACC_FINAL) != (ACC_STATIC or ACC_FINAL)) {
                FieldKnowledge(actual, FieldOriginKind.UNRESOLVED_VALUE)
            } else {
                val attribute = constantAttribute(declaration)
                if (attribute != null) FieldKnowledge(actual, FieldOriginKind.CONSTANT_VALUE_ATTRIBUTE, attribute)
                else {
                    val computed = if (allowInitializer) initializerSummary(declaration.owner)[actual] else null
                    if (computed != null) FieldKnowledge(actual, FieldOriginKind.STATIC_INITIALIZER, computed)
                    // Symbolic references can be propagated through locals and branch joins. Only a
                    // rule's explicit field-signature allowlist can disclose a symbolic value.
                    else if (access and ACC_PUBLIC != 0 && actual.descriptor.startsWith("L") &&
                        actual.descriptor != "Ljava/lang/String;")
                        FieldKnowledge(actual, FieldOriginKind.UNRESOLVED_VALUE, Constant.ApiField(actual))
                    else FieldKnowledge(actual, FieldOriginKind.UNRESOLVED_VALUE)
                }
            }
        }
        if (fields.size < MAX_FIELDS) fields[key] = result
        return result
    }

    private fun resolve(signature: FieldSignature, visited: MutableSet<String>): DeclaredField? {
        if (visited.size >= MAX_HIERARCHY || !visited.add(signature.owner)) return null
        val declaration = declaration(signature.owner) ?: return null
        declaration.fields.firstOrNull { it.name == signature.name && it.desc == signature.descriptor }?.let {
            return DeclaredField(signature.owner, it)
        }
        val interfaces = declaration.interfaces.mapNotNull { resolve(signature.copy(owner = it), visited) }
            .distinctBy { it.signature }
        if (interfaces.size > 1) return null
        if (interfaces.size == 1) return interfaces.single()
        return declaration.superName?.let { resolve(signature.copy(owner = it), visited) }
    }

    private fun constantAttribute(field: DeclaredField): Constant? {
        val value = Constant.from(field.node.value) ?: return null
        // A crafted class may have both a ConstantValue and a write in <clinit>. Do not assert
        // the attribute remains the value if it is overwritten or the initializer cannot be read.
        val owner = declaration(field.owner) ?: return null
        if (owner.methods.any { it.name == "<clinit>" && it.desc == "()V" }) {
            val body = initializer(field.owner) ?: return null
            // Conservatively reject matching writes even if the symbolic owner is an alias.
            if (body.instructions.any { it is FieldInsnNode && it.opcode == PUTSTATIC &&
                    it.name == field.node.name && it.desc == field.node.desc }) return null
        }
        return value.takeIf { matchesDescriptor(it, field.node.desc) }
    }

    private fun initializerSummary(owner: String): Map<FieldSignature, Constant> {
        summaries[owner]?.let { return it }
        val result = inferInitializer(owner)
        if (summaries.size < MAX_CLASSES) summaries[owner] = result
        return result
    }

    /** A deliberately restricted proof: straight-line, pure, single-assignment static initialization. */
    private fun inferInitializer(owner: String): Map<FieldSignature, Constant> {
        val info = declaration(owner) ?: return emptyMap()
        // Avoid class-initialization re-entry through nontrivial superclasses/default interfaces.
        if (info.superName != "java/lang/Object" || info.interfaces.isNotEmpty()) return emptyMap()
        val method = initializer(owner) ?: return emptyMap()
        val instructions = method.instructions.toArray()
        if (instructions.size > MAX_INITIALIZER_INSTRUCTIONS || method.tryCatchBlocks.isNotEmpty()) return emptyMap()
        val real = instructions.filter { it.opcode >= 0 }
        if (real.lastOrNull()?.opcode != RETURN || real.count { it.opcode == RETURN } != 1) return emptyMap()
        for (instruction in real) {
            val supported = when (instruction) {
                is LdcInsnNode -> Constant.from(instruction.cst) != null
                is VarInsnNode -> instruction.opcode in ILOAD..ALOAD || instruction.opcode in ISTORE..ASTORE
                is IntInsnNode -> instruction.opcode == BIPUSH || instruction.opcode == SIPUSH
                is IincInsnNode -> true
                is MethodInsnNode -> ConstantOperations.supports(instruction)
                is InvokeDynamicInsnNode -> ConstantOperations.supports(instruction)
                is FieldInsnNode -> when (instruction.opcode) {
                    PUTSTATIC -> instruction.owner == owner
                    // Reading another class may trigger an arbitrary initializer. Do not infer it.
                    GETSTATIC -> instruction.owner == owner && field(FieldSignature(owner, instruction.name, instruction.desc), false).constant != null
                    else -> false
                }
                is InsnNode -> instruction.opcode in ICONST_M1..DCONST_1 || instruction.opcode == ACONST_NULL ||
                    instruction.opcode in POP..SWAP || instruction.opcode in IADD..LXOR ||
                    instruction.opcode in I2L..DCMPG || instruction.opcode == RETURN || instruction.opcode == NOP
                else -> false
            }
            if (!supported) return emptyMap()
        }
        val signature = MethodSignature(owner, "<clinit>", "()V")
        val interpreter = ConstantInterpreter(MethodDebugInfo(signature, method), { field(it, false) })
        val frames = try {
            Analyzer(interpreter).apply { setComputeLimits(4 * 1024 * 1024, 200_000L) }.analyze(owner, method)
        } catch (_: AnalyzerException) {
            return emptyMap()
        } catch (_: RuntimeException) {
            return emptyMap()
        }
        val writes = HashSet<FieldSignature>()
        val result = linkedMapOf<FieldSignature, Constant>()
        for ((index, instruction) in instructions.withIndex()) {
            if (instruction !is FieldInsnNode || instruction.opcode != PUTSTATIC) continue
            val field = FieldSignature(owner, instruction.name, instruction.desc)
            if (!writes.add(field)) return emptyMap()
            val frame = frames.getOrNull(index) ?: return emptyMap()
            if (frame.stackSize == 0) return emptyMap()
            val value = frame.getStack(frame.stackSize - 1).constants?.singleOrNull() ?: return emptyMap()
            val declared = declaration(owner)?.fields?.singleOrNull { it.name == field.name && it.desc == field.descriptor }
                ?: return emptyMap()
            if (declared.access and ACC_STATIC == 0) return emptyMap()
            if (declared.access and ACC_FINAL != 0 && matchesDescriptor(value, field.descriptor)) result[field] = value
        }
        return result
    }

    private fun matchesDescriptor(value: Constant, descriptor: String): Boolean = when (value) {
        is Constant.IntValue -> when (descriptor) {
            "I" -> true
            "Z" -> value.value in 0..1
            "B" -> value.value in Byte.MIN_VALUE..Byte.MAX_VALUE
            "C" -> value.value in Char.MIN_VALUE.code..Char.MAX_VALUE.code
            "S" -> value.value in Short.MIN_VALUE..Short.MAX_VALUE
            else -> false
        }
        is Constant.LongValue -> descriptor == "J"
        is Constant.FloatValue -> descriptor == "F"
        is Constant.DoubleValue -> descriptor == "D"
        is Constant.StringValue -> descriptor == "Ljava/lang/String;"
        else -> false
    }

    private fun declaration(owner: String): ClassNode? {
        if (declarations.containsKey(owner)) return declarations[owner]
        val value = try {
            bytes(owner)?.let { bytes -> ClassNode().apply {
                ClassReader(bytes).accept(this, ClassReader.SKIP_CODE or ClassReader.SKIP_DEBUG or ClassReader.SKIP_FRAMES)
            }.takeIf { it.name == owner } }
        } catch (_: RuntimeException) { null }
        if (declarations.size < MAX_CLASSES) declarations[owner] = value
        return value
    }

    private fun initializer(owner: String): MethodNode? {
        if (initializers.containsKey(owner)) return initializers[owner]
        val method = readMethod(MethodSignature(owner, "<clinit>", "()V"))
        if (initializers.size < MAX_CLASSES) initializers[owner] = method
        return method
    }

    private fun readMethod(signature: MethodSignature): MethodNode? = try {
        bytes(signature.owner)?.let { bytes ->
            val node = object : ClassNode(ASM9) {
                override fun visitMethod(access: Int, name: String, descriptor: String, genericSignature: String?,
                                         exceptions: Array<out String>?): MethodVisitor? =
                    if (name == signature.name && descriptor == signature.descriptor)
                        super.visitMethod(access, name, descriptor, genericSignature, exceptions) else null
            }
            ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES)
            if (node.name == signature.owner) node.methods.singleOrNull() else null
        }
    } catch (_: RuntimeException) { null }

    private fun bytes(owner: String) = if (owner == currentOwner) currentBytes else lookup.findClass(owner)

    companion object {
        private const val MAX_CLASSES = 128
        private const val MAX_FIELDS = 2_048
        private const val MAX_METHOD_NAMES = 512
        private const val MAX_HIERARCHY = 64
        private const val MAX_INITIALIZER_INSTRUCTIONS = 512
    }
}
