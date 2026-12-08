package net.codesup.cbom.rules

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*

/** Resolved component selector. A pack may advertise the libraries it understands. */
data class CryptoDependencySelector(val group: String, val name: String? = null, val version: String? = null) {
    fun matches(component: ComponentIdentity): Boolean = component.group == group &&
        (name == null || component.name == name) && (version == null || component.version == version)
}

interface CryptoRulePack {
    val info: RulePackInfo
    val dependencies: List<CryptoDependencySelector> get() = emptyList()
    val metadata: MetadataAllowlist get() = MetadataAllowlist.EMPTY
    val auxiliaryEffects: Map<MethodSignature, CallEffect> get() = emptyMap()
    val mutableParameterTypes: Set<String> get() = emptySet()
    val rules: List<CryptoRule>
    fun correlate(finding: CryptoFinding, sources: CreationSourceLookup): CryptoFinding = finding
}

data class CreationSources(val findings: List<CryptoFinding>, val hasUnknownAlternative: Boolean)

/** Resolve configuration producers at the call's actual baseline or contextual location. */
fun interface CreationSourceLookup {
    fun resolve(consumer: CryptoFinding, objects: ObjectStateEvidence?): CreationSources
    fun reaching(consumer: CryptoFinding, calls: ReachingCalls?): CreationSources = CreationSources(emptyList(), true)
}

/** Rules are exact declarations. A concrete invoked-owner selector refines inherited APIs. */
class CryptoRule(
    val id: String,
    val declaration: MethodSignature,
    val role: ProcedureRole,
    val service: CryptoService,
    val documentation: String,
    val invokedOwner: String? = null,
    val effect: CallEffect = CallEffect.UNKNOWN,
    val normalize: (Invocation) -> ProcedureNormalization,
)

class CryptoKnowledgeBase(val packs: List<CryptoRulePack>) {
    private data class Registered(val pack: RulePackInfo, val rule: CryptoRule)
    private val registered = packs.flatMap { pack -> pack.rules.map { Registered(pack.info, it) } }
    private val byDeclaration = registered.groupBy { it.rule.declaration }
    private val byPackId = packs.associateBy { it.info.id }
    private val auxiliary = packs.flatMap { it.auxiliaryEffects.entries }.groupBy({ it.key }, { it.value })
    private val mutableParameters = packs.flatMap { it.mutableParameterTypes }.toSet()

    init {
        require(packs.map { it.info.id }.distinct().size == packs.size) { "Rule pack IDs must be unique" }
        require(registered.map { it.pack.id to it.rule.id }.distinct().size == registered.size) { "Rule IDs must be unique within their pack" }
    }

    val metadata: MetadataAllowlist = packs.fold(MetadataAllowlist.EMPTY) { combined, pack -> combined + pack.metadata }
    fun identifies(component: ComponentIdentity) = packs.any { pack -> pack.dependencies.any { it.matches(component) } }

    /** Analysis-relevant rule/effect fingerprint. Normalization itself always runs afresh. */
    fun cacheFingerprint(): String {
        val hash = AnalysisFingerprint("crypto-rules-v2").add(metadata.fingerprint())
        hash.add(packs.size)
        for (pack in packs) {
            hash.add(pack.info.id).add(pack.info.version)
            val dependencies = pack.dependencies
            hash.add(dependencies.size)
            dependencies.forEach { hash.add(it.group).add(it.name).add(it.version) }
        }
        hash.add(registered.size)
        for ((pack, rule) in registered) {
            hash.add(pack.id).add(pack.version).add(rule.id).add(rule.declaration)
                .add(rule.invokedOwner).add(rule.role.name).add(rule.service.name)
            hash.addEffect(rule.effect)
        }
        hash.add(mutableParameters.size); mutableParameters.sorted().forEach { hash.add(it) }
        hash.add(auxiliary.size)
        auxiliary.entries.sortedBy { it.key.toString() }.forEach { (method, effects) ->
            hash.add(method).add(effects.size)
            effects.forEach { hash.addEffect(it) }
        }
        return hash.finish()
    }

    private fun AnalysisFingerprint.addEffect(effect: CallEffect) {
        add(effect.receiver.name).add(effect.freshResult).add(effect.configurationSlot).add(effect.instanceFactory)
            .add(effect.invalidateDependents).add(effect.snapshotRetainedInputs)
        add(effect.borrowedArguments.size); effect.borrowedArguments.sorted().forEach { add(it) }
        add(effect.capturedArguments.size); effect.capturedArguments.sorted().forEach { add(it) }
        val result = effect.resultProvenance
        add(result != null)
        if (result != null) {
            add(result.receiver)
            add(result.arguments.size); result.arguments.sorted().forEach { add(it) }
            add(result.orderedArguments.size); result.orderedArguments.sorted().forEach { add(it) }
        }
    }

    private fun candidates(declaration: MethodSignature, invokedOwner: String): List<Registered> {
        val matching = byDeclaration[declaration].orEmpty().filter {
            it.rule.invokedOwner == null || it.rule.invokedOwner == invokedOwner
        }
        return matching.filter { it.rule.invokedOwner != null }.ifEmpty { matching }
    }

    /** Use exactly the same selection logic for abstract state effects and normalization. */
    val effects = object : CallEffectLookup {
        override fun effect(invoked: MethodSignature, kind: InvocationKind, match: ApiMatch) =
            candidates(match.declaration, invoked.owner).singleOrNull()?.rule?.effect?.takeIf {
                (!it.freshResult || kind == InvocationKind.STATIC || (it.instanceFactory && kind == InvocationKind.VIRTUAL)) &&
                    (it.receiver != ReceiverEffect.INITIALIZE || invoked.name == "<init>")
            } ?: CallEffect.UNKNOWN

        override fun auxiliaryEffect(invoked: MethodSignature) = auxiliary[invoked]?.distinct()?.singleOrNull() ?: CallEffect.UNKNOWN
        override fun tracksMutableParameter(type: String) = type in mutableParameters
    }

    /** Apply only rules with an exact signature; conflicting same-specificity rules stay unclassified. */
    fun normalize(occurrences: Iterable<CryptoOccurrence>): CryptoInventory {
        val baseFindings = mutableListOf<CryptoFinding>()
        val unclassified = mutableListOf<UnclassifiedOccurrence>()
        val assets = linkedMapOf<CryptoAlgorithm, MutableList<AssetEvidence>>()
        for (occurrence in occurrences.distinctBy { it.id }) {
            val invocation = occurrence.invocation
            val candidates = candidates(invocation.match.declaration, invocation.invoked.owner)
            if (candidates.isEmpty()) {
                unclassified += UnclassifiedOccurrence(occurrence, UnclassifiedReason.NO_RULE)
                continue
            }
            if (candidates.size != 1) {
                unclassified += UnclassifiedOccurrence(occurrence, UnclassifiedReason.AMBIGUOUS_RULE,
                    candidates.map { "${it.pack.id}:${it.rule.id}" }.sorted())
                continue
            }
            val (pack, rule) = candidates.single()
            val procedure = try { rule.normalize(invocation) } catch (_: RuntimeException) {
                unclassified += UnclassifiedOccurrence(occurrence, UnclassifiedReason.RULE_FAILED, listOf("${pack.id}:${rule.id}"))
                continue
            }
            val finding = CryptoFinding(occurrence, RuleReference(pack, rule.id, rule.documentation), rule.service, rule.role, procedure)
            baseFindings += finding
        }
        val correlation = ReceiverCorrelation(baseFindings)
        val sources = correlation
        val findings = baseFindings.map(correlation::correlate).map { finding ->
            byPackId.getValue(finding.rule.pack.id).correlate(finding, sources)
        }.map { finding ->
            // A selected virtual body can supply exact values inside its conditional context,
            // but another body may be selected. Keep the candidate; do not emit a definitive
            // dependency/function link based solely on a non-unique dispatch assumption.
            val conditional = finding.occurrence.invocation.context?.dispatches?.any {
                it.hasUnknownAlternative || it.candidateTargets.size > 1
            } == true
            if (!conditional) finding else finding.copy(procedure = finding.procedure.copy(
                algorithm = uncertainDispatch(finding.procedure.algorithm),
                referenceDigests = finding.procedure.referenceDigests?.map { reference ->
                    reference.copy(algorithm = uncertainDispatch(reference.algorithm))
                }
            ))
        }
        for (finding in findings) {
            val (algorithms, certainty) = when (val evidence = finding.procedure.algorithm) {
                is AlgorithmEvidence.Known -> setOf(evidence.algorithm) to CandidateCertainty.KNOWN
                is AlgorithmEvidence.Alternatives -> evidence.algorithms to CandidateCertainty.ALTERNATIVE
                is AlgorithmEvidence.Partial -> evidence.algorithms to CandidateCertainty.PARTIAL
                is AlgorithmEvidence.Unresolved -> emptySet<CryptoAlgorithm>() to CandidateCertainty.PARTIAL
            }
            algorithms.forEach { assets.getOrPut(it) { mutableListOf() }.add(AssetEvidence(finding.id, certainty)) }
        }
        return CryptoInventory(assets.map { (algorithm, evidence) -> CryptoAsset(algorithm, evidence.toList()) }
            .sortedWith(compareBy({ it.algorithm.name }, { it.algorithm.primitive.name }, { it.id })),
            findings, unclassified, packs.map { it.info })
    }

    private fun uncertainDispatch(evidence: AlgorithmEvidence): AlgorithmEvidence = when (evidence) {
        is AlgorithmEvidence.Known -> AlgorithmEvidence.Partial(setOf(evidence.algorithm), UnresolvedReason.UNCERTAIN_DISPATCH)
        is AlgorithmEvidence.Alternatives -> AlgorithmEvidence.Partial(evidence.algorithms, UnresolvedReason.UNCERTAIN_DISPATCH)
        else -> evidence
    }
}
