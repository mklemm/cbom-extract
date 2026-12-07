package net.codesup.cbom.rules

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*

/** Translate only approved argument values, conserving unknowns and partial alternatives. */
fun Invocation.algorithmFrom(index: Int, normalize: (MetadataValue) -> CryptoAlgorithm?): Pair<AlgorithmEvidence, AlgorithmSource> {
    val argument = arguments.getOrNull(index) ?: return AlgorithmEvidence.Unresolved(UnresolvedReason.UNKNOWN_ARGUMENT) to AlgorithmSource.NotApplicable
    val evidence = when (val input = argument.evidence) {
        ArgumentEvidence.Unknown -> AlgorithmEvidence.Unresolved(UnresolvedReason.UNKNOWN_ARGUMENT)
        ArgumentEvidence.NotDisclosed -> AlgorithmEvidence.Unresolved(UnresolvedReason.NOT_DISCLOSED)
        is ArgumentEvidence.Known -> normalize(input.value)?.let(AlgorithmEvidence::Known)
            ?: AlgorithmEvidence.Unresolved(UnresolvedReason.UNRECOGNIZED_IDENTIFIER)
        is ArgumentEvidence.Alternatives -> {
            val mapped = input.values.map(normalize)
            val known = mapped.filterNotNull().toSet()
            when {
                known.isEmpty() -> AlgorithmEvidence.Unresolved(UnresolvedReason.UNRECOGNIZED_IDENTIFIER)
                mapped.any { it == null } -> AlgorithmEvidence.Partial(known, UnresolvedReason.UNRECOGNIZED_IDENTIFIER)
                known.size == 1 -> AlgorithmEvidence.Known(known.single())
                else -> AlgorithmEvidence.Alternatives(known)
            }
        }
        is ArgumentEvidence.Conditional -> {
            val known = input.values.mapNotNull(normalize).toSet()
            if (known.isEmpty()) AlgorithmEvidence.Unresolved(UnresolvedReason.CONFIGURATION_OVERRIDE_POSSIBLE)
            else AlgorithmEvidence.Partial(known, UnresolvedReason.CONFIGURATION_OVERRIDE_POSSIBLE)
        }
        is ArgumentEvidence.Partial -> {
            val known = input.values.mapNotNull(normalize).toSet()
            if (known.isEmpty()) AlgorithmEvidence.Unresolved(UnresolvedReason.UNCERTAIN_DISPATCH)
            else AlgorithmEvidence.Partial(known, UnresolvedReason.UNCERTAIN_DISPATCH)
        }
    }
    return evidence to AlgorithmSource.Argument(argument)
}

fun Invocation.parameter(index: Int, role: ParameterRole, transform: (MetadataValue) -> MetadataValue? = { it }): NormalizedParameter {
    val source = arguments.getOrNull(index)
    val evidence = when (val input = source?.evidence ?: ArgumentEvidence.Unknown) {
        is ArgumentEvidence.Known -> transform(input.value)?.let(ArgumentEvidence::Known) ?: ArgumentEvidence.Unknown
        is ArgumentEvidence.Alternatives -> {
            val mapped = input.values.map(transform)
            val known = mapped.filterNotNull().toSet()
            when {
                mapped.any { it == null } || known.isEmpty() -> ArgumentEvidence.Unknown
                known.size == 1 -> ArgumentEvidence.Known(known.single())
                else -> ArgumentEvidence.Alternatives(known)
            }
        }
        is ArgumentEvidence.Conditional -> input.values.mapNotNull(transform).toSet().takeIf { it.isNotEmpty() }
            ?.let(ArgumentEvidence::Conditional) ?: ArgumentEvidence.Unknown
        is ArgumentEvidence.Partial -> input.values.mapNotNull(transform).toSet().takeIf { it.isNotEmpty() }
            ?.let(ArgumentEvidence::Partial) ?: ArgumentEvidence.Unknown
        else -> input
    }
    return NormalizedParameter(role, evidence, source)
}

fun fixedAlgorithm(algorithm: CryptoAlgorithm, owner: String, parameters: List<NormalizedParameter> = emptyList(),
                   functions: Set<CryptoFunction> = emptySet()) =
    ProcedureNormalization(AlgorithmEvidence.Known(algorithm), AlgorithmSource.ApiType(owner), parameters, functions)

fun receiverProcedure(parameters: List<NormalizedParameter> = emptyList(), functions: Set<CryptoFunction> = emptySet()) =
    ProcedureNormalization(AlgorithmEvidence.Unresolved(UnresolvedReason.RECEIVER_NOT_LINKED), AlgorithmSource.UnlinkedReceiver, parameters, functions)

fun specification(parameters: List<NormalizedParameter> = emptyList()) =
    ProcedureNormalization(AlgorithmEvidence.Unresolved(UnresolvedReason.NOT_APPLICABLE), AlgorithmSource.NotApplicable, parameters)
