package net.codesup.cbom.bytecode

import net.codesup.cbom.analysis.ArgumentOrigin
import net.codesup.cbom.analysis.FieldSignature
import net.codesup.cbom.analysis.MetadataValue
import net.codesup.cbom.analysis.ObjectIdentity
import org.objectweb.asm.Opcodes.INVOKESTATIC
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.analysis.BasicValue
import org.objectweb.asm.tree.analysis.Value

// Raw analysis values stay private to the engine. Only approved metadata is emitted in a result.
internal sealed interface Constant {
    data class IntValue(val value: Int) : Constant
    data class LongValue(val value: Long) : Constant
    data class FloatValue(val value: Float) : Constant
    data class DoubleValue(val value: Double) : Constant
    data class StringValue(val value: String) : Constant
    /** A class literal for resolving a class-relative resource; not exported metadata. */
    data class ClassLiteral(val owner: String) : Constant
    /** Public final API object reference. Its contents are not evaluated. */
    data class ApiField(val field: FieldSignature) : Constant
    data object ClassLoaderReference : Constant
    /** A fresh, non-escaping StringBuilder chain proven by a separate bytecode pattern check. */
    data class FreshBuilder(val text: String) : Constant
    data class ArrayLength(val value: Int) : Constant
    data object NullValue : Constant

    companion object {
        const val MAX_STRING_LENGTH = 1024
        fun from(value: Any?): Constant? = when (value) {
            is Int -> IntValue(value)
            is Long -> LongValue(value)
            is Float -> FloatValue(value)
            is Double -> DoubleValue(value)
            is String -> string(value)
            else -> null
        }

        fun string(value: String): StringValue? = value.takeIf { it.length <= MAX_STRING_LENGTH }?.let(::StringValue)
    }
}

internal fun Constant.metadata(): MetadataValue? = when (this) {
    is Constant.IntValue -> MetadataValue.Integer(value)
    is Constant.LongValue -> MetadataValue.LongInteger(value)
    is Constant.StringValue -> MetadataValue.Text(value)
    is Constant.ApiField -> MetadataValue.Symbol(field)
    else -> null
}

/** Bounded provenance; truncation is an absorbing state, ensuring convergence at loops. */
internal data class Origins(val entries: Set<ArgumentOrigin> = emptySet(), val truncated: Boolean = false) {
    operator fun plus(other: Origins): Origins {
        if (truncated || other.truncated) return TRUNCATED
        val joined = entries + other.entries
        return if (joined.size > MAX_ORIGINS) TRUNCATED else Origins(joined)
    }
    operator fun plus(origin: ArgumentOrigin): Origins = this + Origins(setOf(origin))

    companion object {
        private const val MAX_ORIGINS = 32
        private val TRUNCATED = Origins(emptySet(), true)
    }
}

internal data class PropagatedValue(
    val shape: BasicValue,
    /** Null denotes unknown; finite sets denote possible constants. */
    val constants: Set<Constant>? = null,
    val origins: Origins = Origins(),
    val references: ObjectReferences = ObjectReferences(unknown = shape.isReference),
    /** Candidate constants depend on runtime configuration; an unknown alternative remains. */
    val configurationDependent: Boolean = false,
    /** Known scalar candidates from a non-exhaustive helper dispatch, never a proof for
     * branch pruning or resource lookup. Empty means widened/unsupported (absorbing). */
    val dispatchCandidates: Set<Constant>? = null,
    /** Positions survive only while every path has an immutable list of the same size. */
    val orderedElements: List<ObjectReferences>? = null,
    /** Retain potential element aliases for escape handling even after positions are lost. */
    val containedReferences: ObjectReferences = ObjectReferences(),
) : Value {
    override fun getSize() = shape.size
    fun reachableReferences() = references.merge(containedReferences, MAX_CAPTURED_REFERENCES)
}

internal const val MAX_CAPTURED_REFERENCES = 32

/** Match the fixed-arity JDK overloads. The array/varargs overload requires separate array analysis. */
internal fun MethodInsnNode.isFixedListFactory(): Boolean =
    opcode == INVOKESTATIC && owner == "java/util/List" && name == "of" && desc in fixedListDescriptors

private val fixedListDescriptors = (0..10).mapTo(HashSet()) { count ->
    "(" + "Ljava/lang/Object;".repeat(count) + ")Ljava/util/List;"
}

internal data class ObjectReferences(val identities: Set<ObjectIdentity> = emptySet(),
                                     val unknown: Boolean = false, val overflow: Boolean = false,
                                     /** A NEW instruction proves the allocated class, not merely a declared type. */
                                     val allocatedTypes: Map<ObjectIdentity, String> = emptyMap()) {
    fun merge(other: ObjectReferences, limit: Int = 8): ObjectReferences {
        val union = identities + other.identities
        return if (overflow || other.overflow || union.size > limit) ObjectReferences(unknown = true, overflow = true)
        else ObjectReferences(union, unknown || other.unknown,
            allocatedTypes = allocatedTypes + other.allocatedTypes)
    }
}

internal const val MAX_ALTERNATIVES = 16

internal fun mergeConstants(first: Set<Constant>?, second: Set<Constant>?): Set<Constant>? =
    if (first == null || second == null) null else (first + second).takeIf { it.size <= MAX_ALTERNATIVES }

internal fun mergeDispatchCandidates(first: PropagatedValue, second: PropagatedValue): Set<Constant>? {
    if (first.dispatchCandidates == null && second.dispatchCandidates == null) return null
    if (first.dispatchCandidates?.isEmpty() == true || second.dispatchCandidates?.isEmpty() == true) return emptySet()
    return (first.dispatchCandidates.orEmpty() + second.dispatchCandidates.orEmpty() +
        first.constants.orEmpty() + second.constants.orEmpty()).takeIf { it.size <= MAX_ALTERNATIVES } ?: emptySet()
}

/** Use candidate values only to produce more candidates, never to prove normal control flow. */
internal fun evaluateDispatchCandidates(values: List<PropagatedValue>, operation: (List<PropagatedValue>) -> Set<Constant>?): Set<Constant>? {
    if (values.none { it.dispatchCandidates != null }) return null
    val inputs = values.map { it.copy(constants = it.constants ?: it.dispatchCandidates, dispatchCandidates = null) }
    return operation(inputs) ?: emptySet()
}

/** Bounded Cartesian evaluation; an unsupported alternative must not disappear at a join. */
internal fun evaluate(values: List<PropagatedValue>, operation: (List<Constant>) -> Constant?): Set<Constant>? {
    var combinations: List<List<Constant>> = listOf(emptyList())
    for (value in values) {
        val constants = value.constants ?: return null
        if (combinations.size * constants.size > MAX_ALTERNATIVES) return null
        combinations = combinations.flatMap { prefix -> constants.map { prefix + it } }
    }
    val results = linkedSetOf<Constant>()
    for (combination in combinations) results += operation(combination) ?: return null
    return results.takeIf { it.isNotEmpty() }
}
