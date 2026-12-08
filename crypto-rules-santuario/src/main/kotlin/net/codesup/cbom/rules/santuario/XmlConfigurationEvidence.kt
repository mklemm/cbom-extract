package net.codesup.cbom.rules.santuario

import net.codesup.cbom.analysis.ObjectStateEvidence
import net.codesup.cbom.model.*

internal fun ObjectStateEvidence.definiteCandidate() = candidates.singleOrNull()
    ?.takeUnless { hasUnknownAlternative || it.invalidated || it.repeated }

internal fun algorithmsFrom(findings: List<CryptoFinding>, incomplete: Boolean): AlgorithmEvidence {
    val algorithms = linkedSetOf<CryptoAlgorithm>()
    val reasons = linkedSetOf<UnresolvedReason>()
    if (incomplete) reasons += UnresolvedReason.UNCERTAIN_RECEIVER_STATE
    for (finding in findings) when (val evidence = finding.procedure.algorithm) {
        is AlgorithmEvidence.Known -> algorithms += evidence.algorithm
        is AlgorithmEvidence.Alternatives -> algorithms += evidence.algorithms
        is AlgorithmEvidence.Partial -> { algorithms += evidence.algorithms; reasons += evidence.reason }
        is AlgorithmEvidence.Unresolved -> reasons += evidence.reason
    }
    val reason = reasons.singleOrNull() ?: UnresolvedReason.UNCERTAIN_RECEIVER_STATE
    return when {
        algorithms.isEmpty() -> AlgorithmEvidence.Unresolved(if (reasons.isEmpty()) UnresolvedReason.INCOMPLETE_PARAMETERS else reason)
        reasons.isNotEmpty() -> AlgorithmEvidence.Partial(algorithms, reason)
        algorithms.size == 1 -> AlgorithmEvidence.Known(algorithms.single())
        else -> AlgorithmEvidence.Alternatives(algorithms)
    }
}

internal fun digestEvidence(index: Int, paths: List<Pair<CryptoFinding, ConfigurationPath>>, incomplete: Boolean) =
    ReferenceDigestEvidence(index, algorithmsFrom(paths.map { it.first }, incomplete), paths.mapTo(linkedSetOf()) { it.second }, false)
