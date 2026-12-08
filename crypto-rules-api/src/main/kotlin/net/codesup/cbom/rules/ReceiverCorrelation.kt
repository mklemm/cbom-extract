package net.codesup.cbom.rules

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*

/** Resolve local/qualified reaching sites without combining unrelated calling contexts. */
internal class ReceiverCorrelation(findings: List<CryptoFinding>) : CreationSourceLookup {
    private data class Location(val artifact: ArtifactProvenance, val classEntry: String, val caller: MethodSignature, val index: Int)
    private fun CryptoFinding.location(index: Int = occurrence.invocation.instructionIndex) =
        Location(occurrence.artifact, occurrence.classEntry, occurrence.invocation.caller, index)
    private val byLocation = findings.filter { it.occurrence.invocation.context == null }.associateBy { it.location() }
    private val byContextSite = findings.mapNotNull { finding ->
        val invocation = finding.occurrence.invocation
        invocation.context?.let {
            ContextualCallSite(PhysicalCallSite(invocation.caller, invocation.instructionIndex), it) to finding
        }
    }.groupBy({ it.first }, { it.second })
    private val byId = findings.associateBy { it.id }

    override fun resolve(consumer: CryptoFinding, objects: ObjectStateEvidence?): CreationSources {
        if (objects == null) return CreationSources(emptyList(), true)
        var unknown = objects.hasUnknownAlternative || objects.candidates.isEmpty()
        val findings = objects.candidates.flatMap { candidate ->
            val creation = links(consumer, candidate.creation)
            unknown = unknown || candidate.invalidated || candidate.repeated || creation.mayBeAbsent || creation.truncated ||
                creation.calls.isEmpty()
            creation.calls.mapNotNull { call ->
                val source = call.findingId?.let(byId::get)?.takeIf {
                    it.occurrence.invocation.producedObject == candidate.identity
                }
                if (source == null) unknown = true
                source
            }
        }
        return CreationSources(findings.distinctBy { it.id }, unknown)
    }

    override fun reaching(consumer: CryptoFinding, calls: ReachingCalls?): CreationSources {
        val reaching = calls?.let { links(consumer, it) } ?: return CreationSources(emptyList(), true)
        val findings = reaching.calls.mapNotNull { it.findingId?.let(byId::get) }
        return CreationSources(findings, reaching.mayBeAbsent || reaching.truncated ||
            findings.isEmpty() || findings.size != reaching.calls.size)
    }

    fun correlate(finding: CryptoFinding): CryptoFinding {
        val invocation = finding.occurrence.invocation
        val receiver = invocation.receiverState?.let { correlateObjects(finding, it) }
        val objectParameterIndices = finding.procedure.parameters.filter {
            it.role in setOf(ParameterRole.PARAMETER_OBJECT, ParameterRole.UNDERLYING_DIGEST, ParameterRole.UNDERLYING_CIPHER)
        }.mapNotNull { it.sourceArgument?.index }.toSet()
        val arguments = invocation.arguments.mapNotNull { argument ->
            argument.objectState?.takeIf { it.candidates.isNotEmpty() || argument.index in objectParameterIndices }
                ?.let { argument.index to correlateObjects(finding, it) }
        }.toMap()
        if (receiver == null && arguments.isEmpty() && invocation.producedObject == null) return finding
        val inherited = receiver?.singleDefinite()?.definiteParameters.orEmpty()
        val specification = specificationParameters(finding)
        // A current configuration replaces the initialization slot; don't inherit stale settings
        // onto that call. Its original arguments already describe the configuration being requested.
        val effective = if (finding.role == ProcedureRole.OPERATION) inherited + specification else specification
        val correlation = ObjectCorrelation(receiver, arguments, invocation.producedObject, effective.distinct())
        val originalAlgorithm = finding.procedure.algorithm
        val procedure = if (finding.role in setOf(ProcedureRole.OPERATION, ProcedureRole.CONFIGURATION) &&
            originalAlgorithm is AlgorithmEvidence.Unresolved &&
            originalAlgorithm.reason in setOf(UnresolvedReason.RECEIVER_NOT_LINKED, UnresolvedReason.INCOMPLETE_PARAMETERS)) {
            receiverAlgorithm(receiver)?.let { (algorithm, sources) ->
                finding.procedure.copy(algorithm = algorithm, algorithmSource = AlgorithmSource.Receiver(sources))
            } ?: finding.procedure
        } else finding.procedure
        return finding.copy(procedure = procedure, correlation = correlation)
    }

    private fun correlateObjects(finding: CryptoFinding, evidence: ObjectStateEvidence): CorrelatedObjects =
        CorrelatedObjects(evidence.candidates.map { candidate ->
            val creation = links(finding, candidate.creation)
            val configurations = candidate.configuration.mapValues { links(finding, it.value) }
            val parameters = if (!candidate.invalidated && !candidate.repeated) {
                // Factory parameters remain in their creation finding; configured parameters
                // are kept separately by slot, retaining replacement/absence information.
                configurations.values.flatMap { reaching ->
                    val config = reaching.definiteFinding() ?: return@flatMap emptyList()
                    config.procedure.parameters.map { ParameterLink(it, config.id) } +
                        specificationParameters(config).map { it.copy(viaFindingIds = it.viaFindingIds + config.id) }
                }
            } else emptyList()
            CorrelatedObject(candidate.identity, creation, configurations, candidate.repeated, candidate.invalidated, parameters.distinct())
        }, evidence.hasUnknownAlternative)

    private fun links(finding: CryptoFinding, calls: ReachingCalls): StateCallLinks {
        val sites = if (calls.sites.isNotEmpty())
            calls.sites.sortedWith(compareBy({ it.site.caller.toString() }, { it.site.instructionIndex }, { it.context.toString() }))
                .map { site -> StateCallLink(site.site.instructionIndex, byContextSite[site]?.singleOrNull()?.id, site) }
        else if (finding.occurrence.invocation.context == null)
            calls.instructionIndices.sorted().map { index -> StateCallLink(index, byLocation[finding.location(index)]?.id) }
        else emptyList() // A contextual state must not accidentally resolve against the baseline site.
        return StateCallLinks(sites, calls.mayBeAbsent, calls.truncated)
    }

    private fun StateCallLinks.definiteFinding(): CryptoFinding? =
        if (mayBeAbsent || truncated) null else calls.singleOrNull()?.findingId?.let(byId::get)

    private fun CorrelatedObjects.singleDefinite(): CorrelatedObject? =
        candidates.singleOrNull()?.takeUnless { hasUnknownAlternative || it.invalidated || it.repeated }

    /** Resolve explicit parameter-object arguments; do not treat unrelated keys or data as configuration. */
    private fun specificationParameters(finding: CryptoFinding): List<ParameterLink> =
        finding.procedure.parameters.filter { it.role == ParameterRole.PARAMETER_OBJECT }.flatMap { parameter ->
            val evidence = parameter.sourceArgument?.objectState ?: return@flatMap emptyList()
            val objectState = evidence.candidates.singleOrNull()?.takeUnless { evidence.hasUnknownAlternative || it.invalidated || it.repeated }
                ?: return@flatMap emptyList()
            val spec = links(finding, objectState.creation).definiteFinding()?.takeIf { it.role == ProcedureRole.PARAMETER_SPECIFICATION }
                ?: return@flatMap emptyList()
            spec.procedure.parameters.map { ParameterLink(it, spec.id) }
        }

    private fun receiverAlgorithm(receiver: CorrelatedObjects?): Pair<AlgorithmEvidence, Set<String>>? {
        if (receiver == null || receiver.candidates.isEmpty()) return null
        val sources = linkedSetOf<String>()
        val algorithms = linkedSetOf<CryptoAlgorithm>()
        var uncertain = receiver.hasUnknownAlternative
        for (candidate in receiver.candidates) {
            uncertain = uncertain || candidate.invalidated || candidate.repeated || candidate.creation.mayBeAbsent || candidate.creation.truncated
            if (candidate.creation.calls.isEmpty()) uncertain = true
            for (call in candidate.creation.calls) {
                val factory = call.findingId?.let(byId::get)?.takeIf { it.role == ProcedureRole.FACTORY }
                if (factory == null) { uncertain = true; continue }
                sources += factory.id
                when (val evidence = factory.procedure.algorithm) {
                    is AlgorithmEvidence.Known -> algorithms += evidence.algorithm
                    is AlgorithmEvidence.Alternatives -> algorithms += evidence.algorithms
                    is AlgorithmEvidence.Partial -> { algorithms += evidence.algorithms; uncertain = true }
                    is AlgorithmEvidence.Unresolved -> uncertain = true
                }
            }
        }
        if (algorithms.isEmpty()) return null
        val evidence = when {
            uncertain -> AlgorithmEvidence.Partial(algorithms, UnresolvedReason.UNCERTAIN_RECEIVER_STATE)
            algorithms.size == 1 -> AlgorithmEvidence.Known(algorithms.single())
            else -> AlgorithmEvidence.Alternatives(algorithms)
        }
        return evidence to sources
    }
}
