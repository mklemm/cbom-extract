package net.codesup.cbom.model

import net.codesup.cbom.analysis.*
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.HexFormat

enum class CryptoPrimitive {
    HASH, XOF, MAC, SIGNATURE, BLOCK_CIPHER, STREAM_CIPHER, AEAD, ASYMMETRIC_CIPHER,
    KEY_AGREEMENT, KEY_ENCAPSULATION, KEY_DERIVATION, KEY_GENERATION, KEY_TYPE, RANDOM_GENERATOR, PROTOCOL,
}

/** Identity of a requested procedure, not a provider implementation or evidence of runtime use. */
data class CryptoAlgorithm(
    val name: String,
    val family: String,
    val primitive: CryptoPrimitive,
    val mode: String? = null,
    val padding: String? = null,
    val digest: String? = null,
    val parameterSet: String? = null,
    val curve: String? = null,
    val outputSizeBits: Int? = null,
    val oid: String? = null,
    val keySizeBits: Int? = null,
) {
    val id: String = stableId("algorithm", name, family, primitive.name, mode, padding, digest, parameterSet,
        curve, outputSizeBits?.toString(), oid, keySizeBits?.toString())
}

enum class UnresolvedReason {
    UNKNOWN_ARGUMENT, NOT_DISCLOSED, UNRECOGNIZED_IDENTIFIER, RECEIVER_NOT_LINKED,
    INCOMPLETE_PARAMETERS, NOT_APPLICABLE, UNCERTAIN_RECEIVER_STATE, CONFIGURATION_OVERRIDE_POSSIBLE,
    UNCERTAIN_DISPATCH,
}

sealed interface AlgorithmEvidence {
    data class Known(val algorithm: CryptoAlgorithm) : AlgorithmEvidence
    data class Alternatives(val algorithms: Set<CryptoAlgorithm>) : AlgorithmEvidence
    /** Some alternatives were recognized but the remaining possibilities cannot be normalized. */
    data class Partial(val algorithms: Set<CryptoAlgorithm>, val reason: UnresolvedReason) : AlgorithmEvidence
    data class Unresolved(val reason: UnresolvedReason) : AlgorithmEvidence
}

enum class ProcedureRole { FACTORY, CONFIGURATION, OPERATION, PARAMETER_SPECIFICATION }
enum class CryptoService {
    DIGEST, CIPHER, MAC, SIGNATURE, KEY_PAIR_GENERATOR, KEY_GENERATOR, KEY_FACTORY, KEY_AGREEMENT,
    KEY_DERIVATION, KEY_ENCAPSULATION, RANDOM, TLS, ALGORITHM_PARAMETERS, CERTIFICATE_FACTORY, KEY_STORE, KEY_SPECIFICATION,
    PARAMETER_SPECIFICATION, OTHER,
}

/** An operation is recorded only when the corresponding API call was referenced. */
enum class CryptoFunction {
    DIGEST, DIGEST_UPDATE, MAC, MAC_UPDATE, SIGN, VERIFY, SIGNATURE_UPDATE,
    CIPHER_PROCESS, CIPHER_UPDATE, WRAP_KEY, UNWRAP_KEY, GENERATE_KEY, GENERATE_KEY_PAIR,
    AGREE_KEY, DERIVE_KEY, RANDOM_GENERATION, KEY_IMPORT, ENCAPSULATE, DECAPSULATE,
}

enum class ParameterUnit { BITS, BYTES, COUNT }

/** Open semantic vocabulary; external rule packs may define additional parameter roles. */
data class ParameterRole(val name: String, val unit: ParameterUnit? = null) {
    companion object {
        val ALGORITHM = ParameterRole("algorithm")
        val TRANSFORMATION = ParameterRole("transformation")
        val PROVIDER = ParameterRole("provider")
        val KEY_SIZE = ParameterRole("keySize", ParameterUnit.BITS)
        val TAG_SIZE = ParameterRole("tagSize", ParameterUnit.BITS)
        val DIGEST_SIZE = ParameterRole("digestSize", ParameterUnit.BITS)
        val SECURITY_STRENGTH = ParameterRole("securityStrength", ParameterUnit.BITS)
        val OPERATION_MODE = ParameterRole("operationMode")
        val MODE = ParameterRole("mode")
        val PADDING = ParameterRole("padding")
        val CURVE = ParameterRole("curve")
        val PARAMETER_SET = ParameterRole("parameterSet")
        val PARAMETER_OBJECT = ParameterRole("parameterObject")
        val UNDERLYING_CIPHER = ParameterRole("underlyingCipher")
        val UNDERLYING_DIGEST = ParameterRole("underlyingDigest")
        val ITERATION_COUNT = ParameterRole("iterationCount", ParameterUnit.COUNT)
        val SALT_LENGTH = ParameterRole("saltLength", ParameterUnit.BYTES)
        val CERTAINTY = ParameterRole("certainty", ParameterUnit.COUNT)
        val CERTIFICATE_TYPE = ParameterRole("certificateType")
        val KEY_STORE_TYPE = ParameterRole("keyStoreType")
        val PROTOCOL = ParameterRole("protocol")
    }
}

/** Original argument is retained, including its formal name, origins, and semantic aliases. */
data class NormalizedParameter(
    val role: ParameterRole,
    val evidence: ArgumentEvidence,
    val sourceArgument: InvocationArgument? = null,
)

sealed interface AlgorithmSource {
    data class Argument(val argument: InvocationArgument) : AlgorithmSource
    /** Exact API type/signature semantics, not an inferred receiver identity. */
    data class ApiType(val owner: String) : AlgorithmSource
    /** Algorithm recovered from reaching factory calls, never from nearby lexical call order. */
    data class Receiver(val factoryFindingIds: Set<String>) : AlgorithmSource
    data class Configuration(val sources: Set<ConfigurationPath>) : AlgorithmSource
    data object UnlinkedReceiver : AlgorithmSource
    data object NotApplicable : AlgorithmSource
}

/** A configured algorithm and the ordered calls that carried it to its consumer. */
data class ConfigurationPath(val sourceFindingId: String, val viaFindingIds: List<String>)

data class ReferenceDigestEvidence(
    val index: Int,
    val algorithm: AlgorithmEvidence,
    val sources: Set<ConfigurationPath>,
    /** Whether every possible reference was built with a caller-supplied digest value. */
    val precomputed: Boolean?,
)

data class ProcedureNormalization(
    val algorithm: AlgorithmEvidence,
    val algorithmSource: AlgorithmSource,
    val parameters: List<NormalizedParameter> = emptyList(),
    val functions: Set<CryptoFunction> = emptySet(),
    /** Null denotes an unresolved or inapplicable reference list. An empty list is proven empty. */
    val referenceDigests: List<ReferenceDigestEvidence>? = null,
)

data class ArtifactProvenance(
    val kind: String,
    val location: String?,
    val sha256: String?,
    val component: ComponentIdentity? = null,
    val role: ClasspathRole? = null,
    val jdkRuntimeVersion: String? = null,
)

enum class OccurrenceOrigin { CLIENT_REFERENCE, REACHED_IMPLEMENTATION }
enum class DispatchEvidence { DIRECT_DECLARATION, POSSIBLE_DECLARED_BODY, UNRESOLVED, OUTSIDE_IMPLEMENTATION }

/** A physical call site or one bounded calling context of that site. */
data class CryptoOccurrence(
    val artifact: ArtifactProvenance,
    val classEntry: String,
    val invocation: Invocation,
    val origin: OccurrenceOrigin,
    val clientEntryPointIds: Set<String> = emptySet(),
    val dispatch: DispatchEvidence? = null,
) {
    val physicalId: String = stableId("occurrence", artifact.kind, artifact.sha256, artifact.component?.group,
        artifact.component?.name, artifact.component?.version, artifact.component?.purl, artifact.jdkRuntimeVersion,
        classEntry, invocation.caller.owner, invocation.caller.name, invocation.caller.descriptor,
        invocation.instructionIndex.toString())
    /** Retain the original physical identity and distinguish each contextual observation. */
    val id: String = invocation.context?.let { context ->
        val fields = buildList<String?> {
            add(physicalId)
            fun addMethod(method: MethodSignature) {
                add(method.owner); add(method.name); add(method.descriptor)
                val location = context.methodLocations[method]
                add(location?.artifactKind); add(location?.classEntry); add(location?.sha256)
                add(location?.component?.group); add(location?.component?.name); add(location?.component?.version)
                add(location?.component?.purl); add(location?.jdkRuntimeVersion)
            }
            addMethod(context.root)
            for (site in context.callSites) {
                addMethod(site.caller); add(site.instructionIndex.toString())
            }
            if (context.rootKind != ContextRootKind.REFERENCE_SLICE) add(context.rootKind.name)
            for (dispatch in context.dispatches) {
                add("allocation-dispatch-v1"); add(dispatch.callDepth.toString())
                addMethod(dispatch.site.caller); add(dispatch.site.instructionIndex.toString())
                addMethod(dispatch.invoked); add(dispatch.kind.name); addMethod(dispatch.selected)
                add(dispatch.receiverTypes.size.toString()); dispatch.receiverTypes.sorted().forEach(::add)
                add(dispatch.candidateTargets.size.toString()); dispatch.candidateTargets.sortedBy(MethodSignature::toString).forEach(::addMethod)
                add(dispatch.hasUnknownAlternative.toString())
                add(dispatch.allocations.size.toString())
                for (allocation in dispatch.allocations) {
                    add(allocation.receiverType); addMethod(allocation.site.caller); add(allocation.site.instructionIndex.toString())
                    add((allocation.root != null).toString()); allocation.root?.let { addMethod(it) }; add(allocation.callSites.size.toString())
                    allocation.callSites.forEach { addMethod(it.caller); add(it.instructionIndex.toString()) }
                    val location = allocation.location
                    add(location?.artifactKind); add(location?.classEntry); add(location?.sha256)
                    add(location?.component?.group); add(location?.component?.name); add(location?.component?.version); add(location?.component?.purl)
                    add(location?.jdkRuntimeVersion)
                }
            }
        }
        stableId("contextual-occurrence", *fields.toTypedArray())
    } ?: physicalId
}

data class RulePackInfo(val id: String, val version: String, val documentation: List<String>, val testedApiVersions: List<String> = emptyList())
data class RuleReference(val pack: RulePackInfo, val ruleId: String, val documentation: String)

data class CryptoFinding(
    val occurrence: CryptoOccurrence,
    val rule: RuleReference,
    val service: CryptoService,
    val role: ProcedureRole,
    val procedure: ProcedureNormalization,
    val correlation: ObjectCorrelation? = null,
) {
    val id: String = stableId("finding", occurrence.id, rule.pack.id, rule.ruleId)
}

enum class CandidateCertainty { KNOWN, ALTERNATIVE, PARTIAL }
data class AssetEvidence(val findingId: String, val certainty: CandidateCertainty)
data class CryptoAsset(val algorithm: CryptoAlgorithm, val evidence: List<AssetEvidence>) {
    val id: String get() = algorithm.id
}

enum class UnclassifiedReason { NO_RULE, AMBIGUOUS_RULE, RULE_FAILED }
data class UnclassifiedOccurrence(val occurrence: CryptoOccurrence, val reason: UnclassifiedReason, val ruleIds: List<String> = emptyList())

data class CryptoInventory(
    val assets: List<CryptoAsset> = emptyList(),
    val findings: List<CryptoFinding> = emptyList(),
    val unclassified: List<UnclassifiedOccurrence> = emptyList(),
    val rulePacks: List<RulePackInfo> = emptyList(),
) {
    val unresolvedFindings: List<CryptoFinding> get() = findings.filter {
        val evidence = it.procedure.algorithm
        evidence is AlgorithmEvidence.Partial || (evidence is AlgorithmEvidence.Unresolved && evidence.reason != UnresolvedReason.NOT_APPLICABLE)
    }
}

/** Stable versioned, length-prefixed identity independent of checkout path. */
private fun stableId(namespace: String, vararg fields: String?): String {
    val digest = MessageDigest.getInstance("SHA-256")
    for (field in arrayOf("v1", namespace, *fields)) {
        val bytes = field?.toByteArray(Charsets.UTF_8)
        digest.update(ByteBuffer.allocate(4).putInt(bytes?.size ?: -1).array())
        if (bytes != null) digest.update(bytes)
    }
    return "$namespace:v1:${HexFormat.of().formatHex(digest.digest())}"
}
