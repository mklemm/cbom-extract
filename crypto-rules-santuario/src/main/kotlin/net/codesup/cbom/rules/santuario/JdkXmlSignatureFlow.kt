package net.codesup.cbom.rules.santuario

import net.codesup.cbom.analysis.ObjectStateEvidence
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.CreationSourceLookup

/** Follow the configuration inputs specified by the JSR 105 construction contracts. */
internal object JdkXmlSignatureFlow {
    private const val ROOT = "javax/xml/crypto/dsig/"
    private const val FACTORY = ROOT + "XMLSignatureFactory"
    private const val SIGNATURE = ROOT + "XMLSignature"
    private const val REFERENCE = ROOT + "Reference"
    private const val SIGNATURE_VALUE = SIGNATURE + "\$SignatureValue"
    private const val MAX_PATHS = 32

    fun correlate(finding: CryptoFinding, sources: CreationSourceLookup): CryptoFinding {
        if (finding.role != ProcedureRole.OPERATION) return finding
        val invocation = finding.occurrence.invocation
        val start = Paths(listOf(listOf(finding)))
        val result = when (invocation.match.declaration.owner) {
            REFERENCE -> {
                val references = sources.follow(start, FACTORY, "newReference") { it.receiver }
                finding.procedure.withAlgorithm(sources.digestMethods(references))
            }
            SIGNATURE, SIGNATURE_VALUE -> {
                val valueOnly = invocation.match.declaration.owner == SIGNATURE_VALUE
                val signatures = if (valueOnly) {
                    val values = sources.follow(start, SIGNATURE, "getSignatureValue") { it.receiver }
                    sources.follow(values, FACTORY, "newXMLSignature") { it.receiver }
                } else sources.follow(start, FACTORY, "newXMLSignature") { it.receiver }
                val infos = sources.follow(signatures, FACTORY, "newSignedInfo") { it.argument(0) }
                val methods = sources.follow(infos, FACTORY, "newSignatureMethod") { it.argument(1) }
                val procedure = finding.procedure.withAlgorithm(methods)
                if (valueOnly) procedure else procedure.copy(referenceDigests = sources.referenceDigests(infos))
            }
            else -> finding.procedure
        }
        return finding.copy(procedure = result)
    }

    private data class Paths(val paths: List<List<CryptoFinding>>, val incomplete: Boolean = false) {
        fun provenance() = paths.mapTo(linkedSetOf()) { path ->
            ConfigurationPath(path.last().id, path.subList(1, path.lastIndex).asReversed().map { it.id })
        }
    }

    private val CryptoFinding.receiver get() = occurrence.invocation.receiverState
    private fun CryptoFinding.argument(index: Int) = occurrence.invocation.arguments.getOrNull(index)?.objectState
    private val CryptoFinding.references get() = occurrence.invocation.arguments.getOrNull(2)?.orderedObjects

    private fun CreationSourceLookup.follow(
        from: Paths, owner: String, method: String, input: (CryptoFinding) -> ObjectStateEvidence?,
    ): Paths {
        var incomplete = from.incomplete
        val next = mutableListOf<List<CryptoFinding>>()
        for (path in from.paths) {
            val consumer = path.last()
            val candidates = resolve(consumer, input(consumer))
            incomplete = incomplete || candidates.hasUnknownAlternative
            for (candidate in candidates.findings) {
                val declaration = candidate.occurrence.invocation.match.declaration
                if (candidate.rule.pack.id != "jdk-xml-dsig" || declaration.owner != owner || declaration.name != method ||
                    next.size >= MAX_PATHS) incomplete = true
                else next += path + candidate
            }
        }
        return Paths(next, incomplete)
    }

    private fun CreationSourceLookup.digestMethods(references: Paths) =
        follow(references, FACTORY, "newDigestMethod") { it.argument(1) }

    private fun CreationSourceLookup.referenceDigests(infos: Paths): List<ReferenceDigestEvidence>? {
        val count = infos.paths.mapNotNull { it.last().references?.size }.distinct().singleOrNull() ?: return null
        // A branch with an unknown list can contain references absent from the known branch.
        // Positional evidence is meaningful only if the list's size is established on every path.
        if (infos.incomplete || infos.paths.any { it.last().references?.size != count }) return null
        return List(count) { index ->
            val references = follow(infos, FACTORY, "newReference") { it.references?.getOrNull(index) }
            val digests = digestMethods(references)
            val precomputed = if (references.incomplete) null else references.paths.map { path ->
                path.last().occurrence.invocation.match.declaration.descriptor.endsWith("[B)L$REFERENCE;")
            }.distinct().singleOrNull()
            ReferenceDigestEvidence(index, digests.algorithm(), digests.provenance(), precomputed)
        }
    }

    private fun ProcedureNormalization.withAlgorithm(paths: Paths): ProcedureNormalization {
        val evidence = paths.algorithm()
        return if (evidence is AlgorithmEvidence.Unresolved) this
        else copy(algorithm = evidence, algorithmSource = AlgorithmSource.Configuration(paths.provenance()))
    }

    private fun Paths.algorithm(): AlgorithmEvidence {
        val possible = linkedSetOf<CryptoAlgorithm>()
        val reasons = linkedSetOf<UnresolvedReason>()
        if (incomplete) reasons += UnresolvedReason.UNCERTAIN_RECEIVER_STATE
        for (path in paths) {
            val source = path.last()
            when (val evidence = source.procedure.algorithm) {
                is AlgorithmEvidence.Known -> possible += evidence.algorithm
                is AlgorithmEvidence.Alternatives -> possible += evidence.algorithms
                is AlgorithmEvidence.Partial -> { possible += evidence.algorithms; reasons += evidence.reason }
                is AlgorithmEvidence.Unresolved -> reasons += evidence.reason
            }
        }
        val unresolved = reasons.singleOrNull() ?: UnresolvedReason.UNCERTAIN_RECEIVER_STATE
        return when {
            possible.isEmpty() -> AlgorithmEvidence.Unresolved(if (reasons.isEmpty()) UnresolvedReason.RECEIVER_NOT_LINKED else unresolved)
            reasons.isNotEmpty() -> AlgorithmEvidence.Partial(possible, unresolved)
            possible.size == 1 -> AlgorithmEvidence.Known(possible.single())
            else -> AlgorithmEvidence.Alternatives(possible)
        }
    }
}
