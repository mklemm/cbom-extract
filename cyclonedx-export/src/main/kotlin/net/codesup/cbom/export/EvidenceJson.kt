package net.codesup.cbom.export

import com.fasterxml.jackson.databind.ObjectMapper
import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*

/**
 * Explicit serialization of the public, approved evidence model only. Never serialize scanner
 * internals, bytecode, raw constants or undisclosed data. Sort unordered collections to make
 * the property payloads reproducible without relying on reflection or toString implementations.
 */
internal class EvidenceJson(private val mapper: ObjectMapper, private val artifactRef: (ArtifactProvenance) -> String) {
    fun json(value: Any?): String = mapper.writeValueAsString(value)

    fun finding(finding: CryptoFinding, assets: List<Pair<String, CandidateCertainty>>) = record(
        "id" to finding.id,
        "occurrence" to occurrence(finding.occurrence),
        "rule" to record("packId" to finding.rule.pack.id, "packVersion" to finding.rule.pack.version,
            "id" to finding.rule.ruleId, "documentation" to finding.rule.documentation),
        "service" to finding.service.name, "role" to finding.role.name,
        "algorithm" to algorithmEvidence(finding.procedure.algorithm),
        "algorithmSource" to algorithmSource(finding.procedure.algorithmSource),
        "parameters" to finding.procedure.parameters.map(::parameter),
        "functions" to finding.procedure.functions.map { it.name }.sorted(),
        "correlation" to finding.correlation?.let(::correlation),
        "candidateAssets" to assets.sortedBy { it.first }.map { (ref, certainty) ->
            record("bomRef" to ref, "certainty" to certainty.name)
        },
    ).let { fields ->
        val references = finding.procedure.referenceDigests?.map { reference ->
            record("index" to reference.index, "algorithm" to algorithmEvidence(reference.algorithm),
                "sources" to configurationSources(reference.sources), "precomputed" to reference.precomputed)
        }
        if (references == null) fields else fields + ("referenceDigests" to references)
    }

    fun unclassified(value: UnclassifiedOccurrence) = record(
        "occurrence" to occurrence(value.occurrence),
        "reason" to value.reason.name,
        "ruleIds" to value.ruleIds.sorted(),
    )

    fun artifact(value: ArtifactProvenance) = record(
        "bomRef" to artifactRef(value), "kind" to value.kind, "location" to value.location,
        "sha256" to value.sha256, "hashScope" to when {
            value.sha256 == null -> null
            value.kind == "CLASS_DIRECTORY" -> "class-directory-entries"
            value.kind == "JAR" -> "artifact-file"
            else -> "scanner-artifact"
        },
        "component" to value.component?.let { record("group" to it.group, "name" to it.name, "version" to it.version, "purl" to it.purl) },
        "role" to value.role?.name, "jdkRuntimeVersion" to value.jdkRuntimeVersion,
    )

    fun algorithm(value: CryptoAlgorithm) = record(
        "id" to value.id, "name" to value.name, "family" to value.family, "primitive" to value.primitive.name,
        "mode" to value.mode, "padding" to value.padding, "digest" to value.digest,
        "parameterSet" to value.parameterSet, "curve" to value.curve, "outputSizeBits" to value.outputSizeBits,
        "oid" to value.oid, "keySizeBits" to value.keySizeBits,
    )

    fun rulePack(value: RulePackInfo) = record("id" to value.id, "version" to value.version,
        "documentation" to value.documentation.sorted(), "testedApiVersions" to value.testedApiVersions.sorted())

    fun diagnostic(value: ExportDiagnostic) = record("code" to value.code, "location" to value.location, "message" to value.message)

    private fun occurrence(value: CryptoOccurrence) = record(
        "id" to value.id, "physicalId" to value.physicalId, "artifactRef" to artifactRef(value.artifact), "artifact" to artifact(value.artifact),
        "classEntry" to value.classEntry, "origin" to value.origin.name, "classification" to "REFERENCED",
        "dispatch" to value.dispatch?.name, "clientEntryPointIds" to value.clientEntryPointIds.sorted(),
        "invocation" to invocation(value.invocation),
    )

    private fun invocation(value: Invocation) = record(
        "caller" to method(value.caller), "instructionIndex" to value.instructionIndex,
        "sourceFile" to value.sourceFile, "sourceLine" to value.sourceLine, "invoked" to method(value.invoked),
        "kind" to value.kind.name, "declaration" to method(value.match.declaration),
        "targets" to value.match.targets.sorted(), "formalParameterNames" to value.match.parameterNames.map { it?.let(::name) },
        "arguments" to value.arguments.sortedBy { it.index }.map(::argument),
        "methodEntryReachable" to value.methodEntryReachable, "receiverState" to value.receiverState?.let(::objectState),
        "producedObject" to value.producedObject?.let(::identity), "context" to value.context?.let(::context),
    )

    private fun algorithmEvidence(value: AlgorithmEvidence): Map<String, Any?> = when(value) {
        is AlgorithmEvidence.Known -> record("status" to "KNOWN", "algorithmRefs" to listOf(value.algorithm.id))
        is AlgorithmEvidence.Alternatives -> record("status" to "ALTERNATIVES", "algorithmRefs" to value.algorithms.map { it.id }.sorted())
        is AlgorithmEvidence.Partial -> record("status" to "PARTIAL", "algorithmRefs" to value.algorithms.map { it.id }.sorted(), "reason" to value.reason.name)
        is AlgorithmEvidence.Unresolved -> record("status" to "UNRESOLVED", "algorithmRefs" to emptyList<String>(), "reason" to value.reason.name)
    }

    private fun algorithmSource(value: AlgorithmSource): Map<String, Any?> = when (value) {
        is AlgorithmSource.Argument -> record("kind" to "ARGUMENT", "argument" to argument(value.argument))
        is AlgorithmSource.ApiType -> record("kind" to "API_TYPE", "owner" to value.owner)
        is AlgorithmSource.Receiver -> record("kind" to "RECEIVER", "factoryFindingIds" to value.factoryFindingIds.sorted())
        is AlgorithmSource.Configuration -> record("kind" to "CONFIGURATION", "sources" to configurationSources(value.sources))
        AlgorithmSource.UnlinkedReceiver -> record("kind" to "UNLINKED_RECEIVER")
        AlgorithmSource.NotApplicable -> record("kind" to "NOT_APPLICABLE")
    }

    private fun configurationSources(sources: Set<ConfigurationPath>) =
        sources.map { record("sourceFindingId" to it.sourceFindingId, "viaFindingIds" to it.viaFindingIds) }.sortedBy(::json)

    private fun argument(value: InvocationArgument) = record(
        "index" to value.index, "descriptor" to value.descriptor, "evidence" to argumentEvidence(value.evidence),
        "parameterName" to value.parameterName?.let(::name),
        "origins" to value.origins.map(::origin).sortedBy(::json), "provenanceTruncated" to value.provenanceTruncated,
        "semanticLabels" to value.semanticLabels.map { (key, label) ->
            record("value" to metadata(key), "label" to label)
        }.sortedBy(::json), "objectState" to value.objectState?.let(::objectState),
    ).let { fields ->
        val objects = value.orderedObjects?.map(::objectState)
        if (objects == null) fields else fields + ("orderedObjects" to objects)
    }

    private fun argumentEvidence(value: ArgumentEvidence): Map<String, Any?> = when(value) {
        is ArgumentEvidence.Known -> record("status" to "KNOWN", "value" to metadata(value.value))
        is ArgumentEvidence.Alternatives -> record("status" to "ALTERNATIVES", "values" to value.values.map(::metadata).sortedBy(::json))
        is ArgumentEvidence.Conditional -> record("status" to "CONDITIONAL", "values" to value.values.map(::metadata).sortedBy(::json),
            "runtimeOverridePossible" to true)
        is ArgumentEvidence.Partial -> record("status" to "PARTIAL", "values" to value.values.map(::metadata).sortedBy(::json),
            "reason" to "UNRESOLVED_HELPER_ALTERNATIVE")
        ArgumentEvidence.NotDisclosed -> record("status" to "NOT_DISCLOSED")
        ArgumentEvidence.Unknown -> record("status" to "UNKNOWN")
    }

    private fun metadata(value: MetadataValue): Map<String, Any?> = when(value) {
        is MetadataValue.Text -> record("type" to "TEXT", "value" to value.value)
        is MetadataValue.Integer -> record("type" to "INTEGER", "value" to value.value)
        is MetadataValue.LongInteger -> record("type" to "LONG_INTEGER", "value" to value.value)
        is MetadataValue.Symbol -> record("type" to "SYMBOL", "field" to record("owner" to value.field.owner,
            "name" to value.field.name, "descriptor" to value.field.descriptor))
        is MetadataValue.TextList -> record("type" to "TEXT_LIST", "values" to value.values)
    }

    private fun origin(value: ArgumentOrigin): Map<String, Any?> = when(value) {
        is ArgumentOrigin.Literal -> record("kind" to "LITERAL", "instructionIndex" to value.instructionIndex, "site" to value.site?.let(::contextualSite))
        is ArgumentOrigin.Field -> record("kind" to "FIELD", "field" to record("owner" to value.signature.owner,
            "name" to value.signature.name, "descriptor" to value.signature.descriptor), "fieldOrigin" to value.kind.name,
            "site" to value.site?.let(::contextualSite))
        is ArgumentOrigin.LocalVariable -> record("kind" to "LOCAL_VARIABLE", "caller" to method(value.caller),
            "slot" to value.slot, "name" to value.name, "context" to value.context?.let(::context))
        is ArgumentOrigin.CallerParameter -> record("kind" to "CALLER_PARAMETER", "caller" to method(value.caller),
            "index" to value.index, "name" to value.name?.let(::name), "context" to value.context?.let(::context))
        is ArgumentOrigin.Computation -> record("kind" to "COMPUTATION", "instructionIndex" to value.instructionIndex,
            "operation" to value.operation, "site" to value.site?.let(::contextualSite))
        is ArgumentOrigin.ConfigurationRead -> record("kind" to "CONFIGURATION_READ", "key" to value.key,
            "source" to value.source.name, "instructionIndex" to value.instructionIndex,
            "runtimeOverridePossible" to true, "resource" to value.resource?.let {
                record("artifactKind" to it.artifactKind, "location" to it.location, "resourceEntry" to it.resourceEntry,
                    "component" to it.component?.let { component -> record("group" to component.group, "name" to component.name,
                        "version" to component.version, "purl" to component.purl) }, "role" to it.role?.name)
            }, "site" to value.site?.let(::contextualSite))
        is ArgumentOrigin.PassedArgument -> record("kind" to "PASSED_ARGUMENT", "site" to contextualSite(value.site),
            "target" to method(value.target), "argumentIndex" to value.argumentIndex, "targetContext" to value.targetContext?.let(::context))
        is ArgumentOrigin.ReturnedValue -> record("kind" to "RETURNED_VALUE", "site" to contextualSite(value.site),
            "target" to method(value.target), "targetContext" to value.targetContext?.let(::context))
    }

    private fun parameter(value: NormalizedParameter) = record(
        "role" to value.role.name, "unit" to value.role.unit?.name, "evidence" to argumentEvidence(value.evidence),
        "sourceArgument" to value.sourceArgument?.let(::argument),
    )

    private fun name(value: FormalParameterName) = record("name" to value.name, "source" to value.source.name)
    private fun method(value: MethodSignature) = record("owner" to value.owner, "name" to value.name, "descriptor" to value.descriptor)
    private fun physicalSite(value: PhysicalCallSite) = record("caller" to method(value.caller), "instructionIndex" to value.instructionIndex)
    private fun methodLocation(signature: MethodSignature, location: MethodLocation) =
        record("method" to method(signature), "classEntry" to location.classEntry,
            "artifactKind" to location.artifactKind, "location" to location.location, "sha256" to location.sha256,
            "component" to location.component?.let { record("group" to it.group, "name" to it.name, "version" to it.version, "purl" to it.purl) },
            "role" to location.role?.name, "jdkRuntimeVersion" to location.jdkRuntimeVersion)
    fun context(value: AnalysisContext) = record("root" to method(value.root), "callSites" to value.callSites.map(::physicalSite),
        "methodLocations" to value.methodLocations.entries.sortedBy { it.key.toString() }.map { (signature, location) ->
            methodLocation(signature, location)
        }) + buildMap<String, Any?> {
        if (value.rootKind != ContextRootKind.REFERENCE_SLICE) put("rootKind", value.rootKind.name)
        if (value.dispatches.isNotEmpty()) put("dispatches", value.dispatches.map { dispatch ->
            record("site" to physicalSite(dispatch.site), "invoked" to method(dispatch.invoked), "kind" to dispatch.kind.name,
                "selected" to method(dispatch.selected), "receiverTypes" to dispatch.receiverTypes.sorted(),
                "candidateTargets" to dispatch.candidateTargets.sortedBy(MethodSignature::toString).map(::method),
                "hasUnknownAlternative" to dispatch.hasUnknownAlternative, "callDepth" to dispatch.callDepth,
                "allocations" to dispatch.allocations.map { allocation ->
                    record("receiverType" to allocation.receiverType, "site" to physicalSite(allocation.site),
                        "root" to allocation.root?.let(::method), "callSites" to allocation.callSites.map(::physicalSite),
                        "location" to allocation.location?.let { methodLocation(allocation.site.caller, it) })
                })
        })
    }
    private fun contextualSite(value: ContextualCallSite) = record("site" to physicalSite(value.site), "context" to context(value.context))
    private fun identity(value: ObjectIdentity) = record("caller" to method(value.caller),
        "instructionIndex" to value.instructionIndex, "kind" to value.kind.name, "context" to value.context?.let(::context))

    private fun objectState(value: ObjectStateEvidence) = record("hasUnknownAlternative" to value.hasUnknownAlternative,
        "candidates" to value.candidates.map { candidate ->
            record("identity" to identity(candidate.identity), "creation" to reaching(candidate.creation),
                "configuration" to candidate.configuration.toSortedMap().mapValues { reaching(it.value) },
                "repeated" to candidate.repeated, "invalidated" to candidate.invalidated)
        }.sortedBy(::json))

    private fun reaching(value: ReachingCalls) = record("instructionIndices" to value.instructionIndices.sorted(),
        "mayBeAbsent" to value.mayBeAbsent, "truncated" to value.truncated,
        "sites" to value.sites.map(::contextualSite).sortedBy(::json))

    private fun correlation(value: ObjectCorrelation) = record(
        "receiver" to value.receiver?.let(::correlatedObjects),
        "arguments" to value.arguments.toSortedMap().map { (index, objects) ->
            record("index" to index, "objects" to correlatedObjects(objects))
        }, "producedObject" to value.producedObject?.let(::identity),
        "effectiveParameters" to value.effectiveParameters.map(::parameterLink).sortedBy(::json),
    )

    private fun correlatedObjects(value: CorrelatedObjects) = record("hasUnknownAlternative" to value.hasUnknownAlternative,
        "candidates" to value.candidates.map { candidate ->
            record("identity" to identity(candidate.identity), "creation" to stateCalls(candidate.creation),
                "configuration" to candidate.configuration.toSortedMap().mapValues { stateCalls(it.value) },
                "repeated" to candidate.repeated, "invalidated" to candidate.invalidated,
                "definiteParameters" to candidate.definiteParameters.map(::parameterLink).sortedBy(::json))
        }.sortedBy(::json))

    private fun stateCalls(value: StateCallLinks) = record("calls" to value.calls.map {
        record("instructionIndex" to it.instructionIndex, "findingId" to it.findingId, "site" to it.site?.let(::contextualSite))
    }.sortedBy(::json), "mayBeAbsent" to value.mayBeAbsent, "truncated" to value.truncated)

    private fun parameterLink(value: ParameterLink) = record("parameter" to parameter(value.parameter),
        "sourceFindingId" to value.sourceFindingId, "viaFindingIds" to value.viaFindingIds)
}

internal fun record(vararg fields: Pair<String, Any?>): Map<String, Any?> = linkedMapOf(*fields)
