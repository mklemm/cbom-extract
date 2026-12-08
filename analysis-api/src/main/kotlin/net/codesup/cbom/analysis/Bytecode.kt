package net.codesup.cbom.analysis

import kotlinx.serialization.Serializable
import java.util.Locale

/** JVM internal names (slash-separated) and exact JVM method descriptors. */
@Serializable
data class MethodSignature(val owner: String, val name: String, val descriptor: String) {
    override fun toString() = "$owner.$name$descriptor"
}

@Serializable
data class FieldSignature(val owner: String, val name: String, val descriptor: String)

@Serializable
enum class ParameterNameSource { METHOD_PARAMETERS, LOCAL_VARIABLE_TABLE }
@Serializable
data class FormalParameterName(val name: String, val source: ParameterNameSource)

@Serializable
data class MethodDescription(
    val signature: MethodSignature,
    val isPublic: Boolean,
    val isStatic: Boolean,
    val hasCode: Boolean = true,
    val isFinal: Boolean = false,
    val isPrivate: Boolean = false,
    val parameterNames: List<FormalParameterName?> = emptyList(),
)

@Serializable
data class ClassDescription(
    val name: String,
    val isPublic: Boolean,
    val superName: String?,
    val interfaces: List<String>,
    val methods: List<MethodDescription>,
    val enclosingClassName: String? = null,
    val isFinal: Boolean = false,
)

@Serializable
enum class InvocationKind { STATIC, VIRTUAL, INTERFACE, SPECIAL }

@Serializable
data class ApiMatch(val declaration: MethodSignature, val targets: Set<String>,
                    val parameterNames: List<FormalParameterName?> = emptyList())

fun interface ApiMatcher {
    fun match(method: MethodSignature, kind: InvocationKind): ApiMatch?
}

/** Only explicitly permitted non-secret metadata is exposed. */
@Serializable
sealed interface MetadataValue {
    @Serializable data class Text(val value: String) : MetadataValue
    @Serializable data class Integer(val value: Int) : MetadataValue
    @Serializable data class LongInteger(val value: Long) : MetadataValue
    /** A documented public static final API field, not the contents of the referenced object. */
    @Serializable data class Symbol(val field: FieldSignature) : MetadataValue
    /** Ordered, approved literal metadata in a fresh inline String array (not branch alternatives). */
    @Serializable data class TextList(val values: List<String>) : MetadataValue
}

data class ArgumentKey(val method: MethodSignature, val index: Int)

/** Explicit non-secret enums and bounded numeric ranges for exact API signatures and argument positions. */
class MetadataAllowlist private constructor(
    private val values: Map<ArgumentKey, Set<MetadataValue>>,
    private val labels: Map<ArgumentKey, Map<MetadataValue, String>>,
    private val caseInsensitiveTextKeys: Set<ArgumentKey>,
    private val integerRanges: Map<ArgumentKey, List<IntRange>>,
    private val arrayTextKeys: Set<ArgumentKey>,
) {
    private val foldedText = caseInsensitiveTextKeys.associateWith { key ->
        values[key].orEmpty().filterIsInstance<MetadataValue.Text>().mapTo(HashSet()) { it.value.uppercase(Locale.ROOT) }
    }

    fun allowsTextList(method: MethodSignature, index: Int) = ArgumentKey(method, index) in arrayTextKeys

    fun permits(method: MethodSignature, index: Int, value: MetadataValue): Boolean {
        if (value is MetadataValue.TextList) return allowsTextList(method, index) &&
            value.values.isNotEmpty() && value.values.size <= 16 &&
            value.values.all { permits(method, index, MetadataValue.Text(it)) }
        val key = ArgumentKey(method, index)
        return value in values[key].orEmpty() || (value is MetadataValue.Text && value.value.all { it.code < 128 } &&
            value.value.uppercase(Locale.ROOT) in foldedText[key].orEmpty()) ||
            (value is MetadataValue.Integer && integerRanges[key].orEmpty().any { value.value in it })
    }

    /** A documented semantic label, not a claim about the spelling of an inlined source constant. */
    fun label(method: MethodSignature, index: Int, value: MetadataValue): String? =
        labels[ArgumentKey(method, index)]?.get(value)?.takeIf { permits(method, index, value) }

    /** Fingerprint the explicit metadata policy, not any value recovered from analyzed bytecode. */
    fun fingerprint(): String {
        val hash = AnalysisFingerprint("metadata-allowlist-v1")
        val keys = (values.keys + labels.keys + caseInsensitiveTextKeys + integerRanges.keys + arrayTextKeys)
            .sortedWith(compareBy({ it.method.owner }, { it.method.name }, { it.method.descriptor }, { it.index }))
        hash.add(keys.size)
        fun type(value: MetadataValue) = when (value) {
            is MetadataValue.Text -> "text"
            is MetadataValue.Integer -> "integer"
            is MetadataValue.LongInteger -> "long"
            is MetadataValue.Symbol -> "symbol"
            is MetadataValue.TextList -> "text-list"
        }
        fun representation(value: MetadataValue) = when (value) {
            is MetadataValue.Text -> value.value
            is MetadataValue.Integer -> value.value.toString()
            is MetadataValue.LongInteger -> value.value.toString()
            is MetadataValue.Symbol -> "${value.field.owner}.${value.field.name}:${value.field.descriptor}"
            is MetadataValue.TextList -> value.values.joinToString("\u0000")
        }
        val order = compareBy<MetadataValue>({ type(it) }, { representation(it) })
        fun value(value: MetadataValue) { hash.add(type(value)).add(representation(value)) }
        for (key in keys) {
            hash.add(key.method).add(key.index).add(key in caseInsensitiveTextKeys).add(key in arrayTextKeys)
            val approved = values[key].orEmpty().sortedWith(order)
            hash.add(approved.size); approved.forEach(::value)
            val names = labels[key].orEmpty().entries.filter { permits(key.method, key.index, it.key) }
                .sortedWith(compareBy(order) { it.key })
            hash.add(names.size); names.forEach { value(it.key); hash.add(it.value) }
            val ranges = integerRanges[key].orEmpty().sortedWith(compareBy({ it.first }, { it.last }))
            hash.add(ranges.size); ranges.forEach { hash.add(it.first).add(it.last) }
        }
        return hash.finish()
    }

    operator fun plus(other: MetadataAllowlist): MetadataAllowlist = of(
        (values.keys + other.values.keys).associateWith { values[it].orEmpty() + other.values[it].orEmpty() },
        (labels.keys + other.labels.keys).associateWith { labels[it].orEmpty() + other.labels[it].orEmpty() },
        caseInsensitiveTextKeys + other.caseInsensitiveTextKeys,
        (integerRanges.keys + other.integerRanges.keys).associateWith { integerRanges[it].orEmpty() + other.integerRanges[it].orEmpty() },
        arrayTextKeys + other.arrayTextKeys,
    )

    companion object {
        val EMPTY = MetadataAllowlist(emptyMap(), emptyMap(), emptySet(), emptyMap(), emptySet())
        fun of(values: Map<ArgumentKey, Set<MetadataValue>>,
               labels: Map<ArgumentKey, Map<MetadataValue, String>> = emptyMap(),
               caseInsensitiveTextKeys: Set<ArgumentKey> = emptySet(),
               integerRanges: Map<ArgumentKey, List<IntRange>> = emptyMap(), arrayTextKeys: Set<ArgumentKey> = emptySet()) =
            MetadataAllowlist(values.mapValues { it.value.toSet() }, labels.mapValues { it.value.toMap() }, caseInsensitiveTextKeys.toSet(),
                integerRanges.mapValues { it.value.toList() }, arrayTextKeys.toSet())
    }
}

@Serializable
sealed interface ArgumentEvidence {
    @Serializable data class Known(val value: MetadataValue) : ArgumentEvidence
    @Serializable data class Alternatives(val values: Set<MetadataValue>) : ArgumentEvidence
    /** Approved configuration candidates; the value may differ when the application runs. */
    @Serializable data class Conditional(val values: Set<MetadataValue>) : ArgumentEvidence
    /** Approved candidates from analyzed helper bodies; an unresolved return alternative remains. */
    @Serializable data class Partial(val values: Set<MetadataValue>) : ArgumentEvidence
    /** A constant value was inferred, but it is not approved metadata. */
    @Serializable data object NotDisclosed : ArgumentEvidence
    /** No supported value could be proven (e.g. data from an external call). */
    @Serializable data object Unknown : ArgumentEvidence
}

@Serializable
enum class FieldOriginKind { CONSTANT_VALUE_ATTRIBUTE, STATIC_INITIALIZER, SYMBOLIC_REFERENCE, UNRESOLVED_VALUE }

/** Names and locations, never the undisclosed values held by fields or variables. */
@Serializable
sealed interface ArgumentOrigin {
    @Serializable data class Literal(val instructionIndex: Int, val site: ContextualCallSite? = null) : ArgumentOrigin
    @Serializable data class Field(val signature: FieldSignature, val kind: FieldOriginKind, val site: ContextualCallSite? = null) : ArgumentOrigin
    @Serializable data class LocalVariable(val caller: MethodSignature, val slot: Int, val name: String?, val context: AnalysisContext? = null) : ArgumentOrigin
    @Serializable data class CallerParameter(val caller: MethodSignature, val index: Int, val name: FormalParameterName?, val context: AnalysisContext? = null) : ArgumentOrigin
    @Serializable data class Computation(val instructionIndex: Int, val operation: String, val site: ContextualCallSite? = null) : ArgumentOrigin
    /** Non-secret property identifier and physical source, never the contents of a property. */
    @Serializable data class ConfigurationRead(val key: String, val source: ConfigurationSource,
        val instructionIndex: Int, val resource: ConfigurationResourceLocation? = null,
        val site: ContextualCallSite? = null) : ArgumentOrigin
    /** A receiver has argumentIndex -1; ordinary parameters use their declared zero-based index. */
    @Serializable data class PassedArgument(val site: ContextualCallSite, val target: MethodSignature, val argumentIndex: Int,
                              val targetContext: AnalysisContext? = null) : ArgumentOrigin
    @Serializable data class ReturnedValue(val site: ContextualCallSite, val target: MethodSignature, val targetContext: AnalysisContext? = null) : ArgumentOrigin
}

@Serializable
data class InvocationArgument(
    val index: Int,
    val descriptor: String,
    val evidence: ArgumentEvidence,
    /** Name of the selected API declaration's formal parameter, if metadata is available. */
    val parameterName: FormalParameterName? = null,
    val origins: Set<ArgumentOrigin> = emptySet(),
    val provenanceTruncated: Boolean = false,
    /** Documented aliases of approved resolved values, separate from actual source names. */
    val semanticLabels: Map<MetadataValue, String> = emptyMap(),
    val objectState: ObjectStateEvidence? = null,
    /** Bounded positional object evidence for an explicitly modeled immutable list argument. */
    val orderedObjects: List<ObjectStateEvidence>? = null,
)

@Serializable
data class Invocation(
    val caller: MethodSignature,
    /** Zero-based index of real bytecode instructions, excluding labels and debug/frame nodes. */
    val instructionIndex: Int,
    val sourceFile: String?,
    val sourceLine: Int?,
    val invoked: MethodSignature,
    val kind: InvocationKind,
    val match: ApiMatch,
    val arguments: List<InvocationArgument>,
    /** Whether the instruction is reachable from its own method entry; null if analysis failed. */
    val methodEntryReachable: Boolean? = null,
    val receiverState: ObjectStateEvidence? = null,
    /** Modeled result provenance or allocated receiver initialized by this call. */
    val producedObject: ObjectIdentity? = null,
    val context: AnalysisContext? = null,
)

@Serializable
data class AnalysisFailure(val method: MethodSignature, val reason: String)

@Serializable
data class BytecodeAnalysisResult(val invocations: List<Invocation>, val failures: List<AnalysisFailure>)

/** Reads the effective classpath definition without loading it. Used for names and constant fields. */
fun interface ClassBytecodeLookup {
    fun findClass(owner: String): ByteArray?
    val configuration: ConfigurationInputs get() = ConfigurationInputs.DISABLED
    /** Excludes JDK/module-image classes and unavailable definitions from resource lookup. */
    fun isClasspathClass(owner: String): Boolean = false
    /** Only normalized classpath-relative .properties names are accepted; never host paths. */
    fun findProperties(resourceName: String): PropertiesResource? = null

    companion object {
        val EMPTY = ClassBytecodeLookup { null }
    }
}

interface BytecodeAnalyzer {
    /** Opt in to persistent caching by declaring a stable semantic identity, including custom configuration. */
    val cacheIdentity: String? get() = null
    fun describe(bytes: ByteArray): ClassDescription
    fun scan(bytes: ByteArray, matcher: ApiMatcher, metadata: MetadataAllowlist,
             lookup: ClassBytecodeLookup = ClassBytecodeLookup.EMPTY,
             effects: CallEffectLookup = CallEffectLookup.EMPTY): BytecodeAnalysisResult
    /** Inspect only the selected declaration, not other method bodies in the implementation class. */
    fun scanMethod(bytes: ByteArray, method: MethodSignature, matcher: ApiMatcher,
                   metadata: MetadataAllowlist, lookup: ClassBytecodeLookup = ClassBytecodeLookup.EMPTY,
                   effects: CallEffectLookup = CallEffectLookup.EMPTY): BytecodeAnalysisResult

    /** A declaration-only call index; never exposes operand values. */
    fun callReferences(bytes: ByteArray): List<MethodCallReference> = emptyList()

    fun analyzeContexts(request: ContextualAnalysisRequest): BytecodeAnalysisResult =
        BytecodeAnalysisResult(emptyList(), request.roots.take(1).map { AnalysisFailure(it, "Contextual analysis unsupported") })
}
