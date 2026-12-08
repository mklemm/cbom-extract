package net.codesup.cbom.bytecode

import net.codesup.cbom.analysis.ArgumentOrigin
import net.codesup.cbom.analysis.FieldOriginKind
import net.codesup.cbom.analysis.FieldSignature
import net.codesup.cbom.analysis.CallEffect
import net.codesup.cbom.analysis.CallEffectLookup
import net.codesup.cbom.analysis.ObjectIdentity
import net.codesup.cbom.analysis.ObjectIdentityKind
import net.codesup.cbom.analysis.PhysicalCallSite
import net.codesup.cbom.analysis.ContextualCallSite
import net.codesup.cbom.analysis.ClassBytecodeLookup
import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.Type
import org.objectweb.asm.tree.*
import org.objectweb.asm.tree.analysis.BasicInterpreter
import org.objectweb.asm.tree.analysis.Interpreter

internal data class FieldKnowledge(val signature: FieldSignature, val kind: FieldOriginKind, val constant: Constant? = null)

/** Forward abstract interpretation. ASM handles frame/stack mechanics; this class handles values. */
internal class ConstantInterpreter(
    private val debug: MethodDebugInfo,
    private val resolveField: (FieldSignature) -> FieldKnowledge,
    private val builders: FreshStringBuilders? = null,
    private val effects: Map<AbstractInsnNode, CallEffect> = emptyMap(),
    private val initialParameters: Map<Int, PropagatedValue> = emptyMap(),
    private val configuration: ClassBytecodeLookup = ClassBytecodeLookup.EMPTY,
    private val propertiesReads: Map<MethodInsnNode, String> = emptyMap(),
    private val effectLookup: CallEffectLookup = CallEffectLookup.EMPTY,
    private val helperReturn: ((MethodInsnNode, List<PropagatedValue>) -> PropagatedValue?)? = null,
) : Interpreter<PropagatedValue>(ASM9) {
    private val basic = BasicInterpreter()

    override fun newValue(type: Type?): PropagatedValue? = basic.newValue(type)?.let(::PropagatedValue)

    override fun newParameterValue(isInstanceMethod: Boolean, local: Int, type: Type): PropagatedValue? =
        newValue(type)?.let { value ->
            val seeded = initialParameters[local]?.copy(shape = value.shape)
                ?: if (type.sort == Type.OBJECT && effectLookup.tracksMutableParameter(type.internalName)) {
                    val identity = ObjectIdentity(debug.signature, local, ObjectIdentityKind.MUTABLE_PARAMETER, debug.context)
                    value.copy(references = ObjectReferences(setOf(identity)))
                } else value
            debug.parameterOrigin(local)?.let { origin -> seeded.copy(origins = seeded.origins + origin) } ?: seeded
        }

    override fun newOperation(insn: AbstractInsnNode): PropagatedValue {
        val shape = basic.newOperation(insn)
        if (insn in builders?.allocations.orEmpty()) return PropagatedValue(shape,
            setOf(Constant.FreshBuilder("")), Origins(setOf(operation(insn, "fresh string builder"))))
        if (insn is FieldInsnNode && insn.opcode == GETSTATIC) {
            val field = resolveField(FieldSignature(insn.owner, insn.name, insn.desc))
            return PropagatedValue(shape, field.constant?.let(::setOf), Origins(setOf(ArgumentOrigin.Field(field.signature, field.kind, site(insn)))))
        }
        val constant = when (insn) {
            is LdcInsnNode -> {
                val type = insn.cst as? Type
                if (configuration.configuration.active && type?.sort == Type.OBJECT) Constant.ClassLiteral(type.internalName)
                else Constant.from(insn.cst)
            }
            is IntInsnNode -> if (insn.opcode == BIPUSH || insn.opcode == SIPUSH) Constant.IntValue(insn.operand) else null
            is InsnNode -> when (insn.opcode) {
                ACONST_NULL -> Constant.NullValue
                in ICONST_M1..ICONST_5 -> Constant.IntValue(insn.opcode - ICONST_0)
                in LCONST_0..LCONST_1 -> Constant.LongValue((insn.opcode - LCONST_0).toLong())
                in FCONST_0..FCONST_2 -> Constant.FloatValue((insn.opcode - FCONST_0).toFloat())
                in DCONST_0..DCONST_1 -> Constant.DoubleValue((insn.opcode - DCONST_0).toDouble())
                else -> null
            }
            else -> null
        }
        val origins = if (constant != null) Origins(setOf(ArgumentOrigin.Literal(debug.instructionIndex(insn), site(insn)))) else Origins()
        return if (insn.opcode == NEW) PropagatedValue(shape, references = reference(insn, ObjectIdentityKind.ALLOCATION,
            (insn as TypeInsnNode).desc))
        else PropagatedValue(shape, constant?.let(::setOf), origins)
    }

    override fun copyOperation(insn: AbstractInsnNode, value: PropagatedValue): PropagatedValue =
        if (insn is VarInsnNode && insn.opcode in ILOAD..ALOAD)
            value.copy(origins = value.origins + debug.localOrigin(insn, insn.`var`)) else value

    override fun unaryOperation(insn: AbstractInsnNode, value: PropagatedValue): PropagatedValue? {
        val shape = basic.unaryOperation(insn, value.shape) ?: return null
        if (insn is FieldInsnNode && insn.opcode == GETFIELD) {
            val field = ArgumentOrigin.Field(FieldSignature(insn.owner, insn.name, insn.desc), FieldOriginKind.UNRESOLVED_VALUE, site(insn))
            return PropagatedValue(shape, origins = value.origins + field, configurationDependent = value.configurationDependent)
        }
        if (insn is IincInsnNode) {
            val constants = evaluate(listOf(value)) { ConstantOperations.binary(IADD, it.single(), Constant.IntValue(insn.incr)) }
            return PropagatedValue(shape, constants, value.origins + debug.localOrigin(insn, insn.`var`) + operation(insn, "increment"),
                configurationDependent = value.configurationDependent,
                dispatchCandidates = evaluateDispatchCandidates(listOf(value)) { inputs -> evaluate(inputs) { ConstantOperations.binary(IADD, it.single(), Constant.IntValue(insn.incr)) } })
        }
        fun calculate(inputs: List<PropagatedValue>) = if (insn.opcode == CHECKCAST && insn is TypeInsnNode) {
            evaluate(inputs) { operands ->
                val constant = operands.single()
                when {
                    constant == Constant.NullValue -> constant
                    constant is Constant.StringValue && insn.desc in setOf("java/lang/String", "java/lang/Object", "java/lang/CharSequence", "java/io/Serializable", "java/lang/Comparable") -> constant
                    constant is Constant.ClassLiteral && insn.desc in setOf("java/lang/Class", "java/lang/Object") -> constant
                    constant == Constant.ClassLoaderReference && insn.desc in setOf("java/lang/ClassLoader", "java/lang/Object") -> constant
                    constant is Constant.ArrayLength && insn.desc == "java/lang/Object" -> constant
                    else -> null
                }
            }
        } else evaluate(inputs) { ConstantOperations.unary(insn.opcode, it.single()) }
        val constants = calculate(listOf(value))
        val candidates = evaluateDispatchCandidates(listOf(value), ::calculate)
        return if (insn.opcode == CHECKCAST) PropagatedValue(shape, constants,
            value.origins + operation(insn, unaryLabel(insn.opcode)), value.references, value.configurationDependent, candidates,
            value.orderedElements, value.containedReferences)
        else PropagatedValue(shape, constants, value.origins + operation(insn, unaryLabel(insn.opcode)),
            configurationDependent = value.configurationDependent, dispatchCandidates = candidates)
    }

    override fun binaryOperation(insn: AbstractInsnNode, first: PropagatedValue, second: PropagatedValue): PropagatedValue? {
        val shape = basic.binaryOperation(insn, first.shape, second.shape) ?: return null
        val constants = evaluate(listOf(first, second)) { ConstantOperations.binary(insn.opcode, it[0], it[1]) }
        return PropagatedValue(shape, constants, first.origins + second.origins + operation(insn, binaryLabel(insn.opcode)),
            configurationDependent = first.configurationDependent || second.configurationDependent,
            dispatchCandidates = evaluateDispatchCandidates(listOf(first, second)) { inputs -> evaluate(inputs) { ConstantOperations.binary(insn.opcode, it[0], it[1]) } })
    }

    override fun ternaryOperation(insn: AbstractInsnNode, first: PropagatedValue, second: PropagatedValue,
                                  third: PropagatedValue): PropagatedValue? =
        basic.ternaryOperation(insn, first.shape, second.shape, third.shape)?.let {
            PropagatedValue(it, origins = first.origins + second.origins + third.origins,
                configurationDependent = first.configurationDependent || second.configurationDependent || third.configurationDependent)
        }

    override fun naryOperation(insn: AbstractInsnNode, values: List<PropagatedValue>): PropagatedValue? {
        val shape = basic.naryOperation(insn, values.map { it.shape }) ?: return null
        if (insn is MethodInsnNode && insn.isFixedListFactory()) {
            val elements = values.takeUnless { inputs -> inputs.any { it.constants?.singleOrNull() == Constant.NullValue } }
                ?.map { it.references }
            val contained = values.fold(ObjectReferences()) { refs, value ->
                refs.merge(value.reachableReferences(), MAX_CAPTURED_REFERENCES)
            }
            val origins = values.fold(Origins()) { acc, value -> acc + value.origins } +
                operation(insn, "java/util/List.of")
            return PropagatedValue(shape, origins = origins, configurationDependent = values.any { it.configurationDependent },
                orderedElements = elements, containedReferences = contained)
        }
        if (insn is MethodInsnNode && configuration.configuration.active) {
            if (insn.isClasspathLoader()) {
                val type = values.singleOrNull()?.takeUnless { it.configurationDependent }?.constants?.singleOrNull() as? Constant.ClassLiteral
                if (type != null && configuration.isClasspathClass(type.owner)) {
                    return PropagatedValue(shape, setOf(Constant.ClassLoaderReference),
                        values.single().origins + operation(insn, "classpath loader reference"))
                }
            }
            configurationRead(insn, values, configuration, propertiesReads[insn])?.let { read ->
                val origins = values.fold(Origins()) { acc, value -> acc + value.origins } +
                    operation(insn, "${insn.owner}.${insn.name}") +
                    ArgumentOrigin.ConfigurationRead(read.key, read.source, debug.instructionIndex(insn), read.resource, site(insn))
                return PropagatedValue(shape, setOf(read.value), origins, configurationDependent = true)
            }
            if (insn.isResourceStream()) {
                val origins = values.fold(Origins()) { acc, value -> acc + value.origins } + operation(insn, "classpath resource stream")
                return PropagatedValue(shape, origins = origins, references = reference(insn, ObjectIdentityKind.FACTORY_RESULT))
            }
        }
        if (insn is MethodInsnNode && effects[insn]?.let { it != CallEffect.UNKNOWN } != true &&
            insn !in builders?.appends.orEmpty() && insn !in builders?.conversions.orEmpty() && !ConstantOperations.supports(insn)) {
            helperReturn?.invoke(insn, values)?.let { returned ->
                // Fresh builder tokens are valid only inside their proven local expression.
                return returned.copy(shape = shape, constants = returned.constants?.takeUnless { constants ->
                    constants.any { it is Constant.FreshBuilder }
                }, dispatchCandidates = returned.dispatchCandidates?.takeUnless { constants -> constants.any { it is Constant.FreshBuilder } })
            }
        }
        fun calculate(inputs: List<PropagatedValue>) = when (insn) {
            is MethodInsnNode -> when {
                insn in builders?.appends.orEmpty() -> evaluate(inputs) { ConstantOperations.appendFreshBuilder(insn, it) }
                insn in builders?.conversions.orEmpty() -> evaluate(inputs) { (it.single() as? Constant.FreshBuilder)?.text?.let(Constant::string) }
                ConstantOperations.supports(insn) -> evaluate(inputs) { ConstantOperations.call(insn, it) }
                else -> null
            }
            is InvokeDynamicInsnNode -> if (ConstantOperations.supports(insn)) evaluate(inputs) { ConstantOperations.concat(insn, it) } else null
            is MultiANewArrayInsnNode -> evaluate(inputs) { parts ->
                val dimensions = parts.map { (it as? Constant.IntValue)?.value ?: return@evaluate null }
                if (dimensions.any { it < 0 }) null else dimensions.firstOrNull()?.let(Constant::ArrayLength)
            }
            else -> null
        }
        val constants = calculate(values)
        val candidates = evaluateDispatchCandidates(values, ::calculate)
        val label = when (insn) {
            is MethodInsnNode -> "${insn.owner}.${insn.name}"
            is InvokeDynamicInsnNode -> if (ConstantOperations.supports(insn)) "string concatenation" else "dynamic call"
            is MultiANewArrayInsnNode -> "array allocation"
            else -> "operation"
        }
        val origins = values.fold(Origins()) { acc, value -> acc + value.origins } + operation(insn, label)
        val conditional = values.any { it.configurationDependent }
        val resultKind = effects[insn]?.resultKind
        return if (shape.isReference && resultKind != null)
            PropagatedValue(shape, constants, origins, reference(insn, resultKind), conditional, candidates)
        else PropagatedValue(shape, constants, origins, configurationDependent = conditional, dispatchCandidates = candidates)
    }

    override fun returnOperation(insn: AbstractInsnNode, value: PropagatedValue, expected: PropagatedValue) =
        basic.returnOperation(insn, value.shape, expected.shape)

    override fun merge(first: PropagatedValue, second: PropagatedValue): PropagatedValue {
        if (first == second) return first
        val shape = basic.merge(first.shape, second.shape)
        val constants = if (first.shape == second.shape) mergeConstants(first.constants, second.constants) else null
        val left = first.orderedElements
        val right = second.orderedElements
        val elements = if (left != null && right != null && left.size == right.size)
            left.zip(right) { a, b -> a.merge(b) } else null
        return PropagatedValue(shape, constants, first.origins + second.origins, first.references.merge(second.references),
            first.configurationDependent || second.configurationDependent,
            if (first.shape == second.shape) mergeDispatchCandidates(first, second) else null, elements,
            first.containedReferences.merge(second.containedReferences, MAX_CAPTURED_REFERENCES))
    }

    private fun reference(insn: AbstractInsnNode, kind: ObjectIdentityKind, allocatedType: String? = null): ObjectReferences {
        val identity = ObjectIdentity(debug.signature, debug.instructionIndex(insn), kind, debug.context)
        return ObjectReferences(setOf(identity), allocatedTypes = allocatedType?.let { mapOf(identity to it) }.orEmpty())
    }

    private fun site(insn: AbstractInsnNode) = debug.context?.let {
        ContextualCallSite(PhysicalCallSite(debug.signature, debug.instructionIndex(insn)), it)
    }
    private fun operation(insn: AbstractInsnNode, label: String) = ArgumentOrigin.Computation(debug.instructionIndex(insn), label, site(insn))

    private fun unaryLabel(opcode: Int) = when (opcode) {
        INEG, LNEG, FNEG, DNEG -> "negation"
        in I2L..I2S -> "primitive conversion"
        ARRAYLENGTH -> "array length"
        NEWARRAY, ANEWARRAY -> "array allocation"
        CHECKCAST -> "type cast"
        else -> "unary operation"
    }

    private fun binaryLabel(opcode: Int) = when (opcode) {
        IADD, LADD, FADD, DADD -> "addition"
        ISUB, LSUB, FSUB, DSUB -> "subtraction"
        IMUL, LMUL, FMUL, DMUL -> "multiplication"
        IDIV, LDIV, FDIV, DDIV -> "division"
        IREM, LREM, FREM, DREM -> "remainder"
        ISHL, LSHL, ISHR, LSHR, IUSHR, LUSHR -> "bit shift"
        IAND, LAND, IOR, LOR, IXOR, LXOR -> "bitwise operation"
        LCMP, FCMPL, FCMPG, DCMPL, DCMPG -> "comparison"
        else -> "binary operation"
    }
}
