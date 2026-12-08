package net.codesup.cbom.export

import com.github.packageurl.MalformedPackageURLException
import com.github.packageurl.PackageURL
import com.fasterxml.jackson.core.JsonProcessingException
import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.ObjectMapper
import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import org.cyclonedx.CycloneDxSchema
import org.cyclonedx.Version
import org.cyclonedx.generators.json.BomJsonGenerator
import org.cyclonedx.model.*
import org.cyclonedx.model.component.crypto.AlgorithmProperties
import org.cyclonedx.model.component.crypto.CryptoProperties
import org.cyclonedx.model.component.crypto.ProtocolProperties
import org.cyclonedx.model.component.crypto.enums.AssetType
import org.cyclonedx.model.component.crypto.enums.CryptoFunction as CdxFunction
import org.cyclonedx.model.component.crypto.enums.Mode
import org.cyclonedx.model.component.crypto.enums.Padding
import org.cyclonedx.model.component.crypto.enums.Primitive
import org.cyclonedx.model.component.crypto.enums.ProtocolType
import org.cyclonedx.model.component.evidence.Occurrence
import org.cyclonedx.parsers.JsonParser
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.security.MessageDigest
import java.util.Date
import java.util.HexFormat
import java.util.Locale
import java.util.UUID

class CbomValidationException(val errors: List<String>) :
    IllegalArgumentException("Invalid CycloneDX 1.7 CBOM: ${errors.joinToString("; ")}")

/**
 * Standalone CycloneDX JSON 1.7 exporter. It consumes only the normalized public evidence;
 * it neither scans nor uploads anything and all schema resources are supplied by the pinned
 * CycloneDX Core dependency.
 */
class CycloneDxExporter {
    private val mapper = ObjectMapper()
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)

    /** Generate and validate the BOM before returning the JSON. */
    fun generate(input: CbomExportInput): String {
        val bom = buildBom(input)
        val json = BomJsonGenerator(bom, Version.VERSION_17).toJsonString() + "\n"
        val errors = validate(json)
        if (errors.isNotEmpty()) throw CbomValidationException(errors)
        return json
    }

    /** Return validation issues from the exact bundled JSON schema; other spec versions are rejected. */
    fun validate(json: String): List<String> {
        val document = try {
            mapper.readTree(json)
        } catch (_: JsonProcessingException) {
            return listOf("Input is not valid JSON")
        }
        if (document == null || !document.isObject) return listOf("A BOM must be a JSON object")
        val errors = JsonParser().validate(document, Version.VERSION_17).map { it.message ?: "Schema violation" }
        return if (document.path("specVersion").asText() != "1.7")
            listOf("Expected specVersion 1.7") + errors else errors
    }

    /** Validate before replacing the output. A failed generation never overwrites an existing BOM. */
    fun write(input: CbomExportInput, output: Path = Path.of("build/reports/cbom.json")): Path {
        val json = generate(input)
        val destination = output.toAbsolutePath().normalize()
        val parent = requireNotNull(destination.parent) { "Output must have a parent directory" }
        Files.createDirectories(parent)
        val temporary = Files.createTempFile(parent, ".cbom-", ".json")
        try {
            Files.writeString(temporary, json, Charsets.UTF_8)
            Files.move(temporary, destination, ATOMIC_MOVE, REPLACE_EXISTING)
        } finally {
            Files.deleteIfExists(temporary)
        }
        return destination
    }

    private fun buildBom(input: CbomExportInput): Bom {
        require(input.application.name.isNotBlank()) { "Application name is required" }
        val inventory = input.inventory
        val occurrences = inventory.findings.map { it.occurrence } + inventory.unclassified.map { it.occurrence }
        val artifacts = (input.artifacts + occurrences.map { it.artifact }).distinct()
        val groups = artifacts.groupBy(::artifactRef).toSortedMap()
        val primary = input.applicationArtifact?.let {
            require(it in input.artifacts) { "Primary application artifact must be among the supplied artifacts" }
            require(it.component?.let { component -> sameCoordinates(component, input.application) } != false) {
                "Primary artifact and application coordinates disagree"
            }
            artifactRef(it)
        } ?: input.artifacts.filter {
            it.role == ClasspathRole.APPLICATION && it.component?.let { component -> sameCoordinates(component, input.application) } != false
        }.map(::artifactRef).distinct().singleOrNull()
        val appRef = primary ?: stableReference("application", input.application.group, input.application.name,
            input.application.version, input.application.purl)
        val evidence = EvidenceJson(mapper, ::artifactRef)

        val application = softwareComponent(appRef, groups[appRef].orEmpty(), evidence, input.application)
        val software = groups.filterKeys { it != appRef }.map { (ref, provenances) -> softwareComponent(ref, provenances, evidence) }
        val findings = inventory.findings.associateBy { it.id }
        require(findings.size == inventory.findings.size) { "Duplicate finding IDs" }
        require(occurrences.map { it.id }.distinct().size == occurrences.size) { "Duplicate occurrence IDs" }
        val assets = inventory.assets.associateBy { it.id }
        require(assets.size == inventory.assets.size) { "Duplicate cryptographic asset IDs" }

        // Every normalized candidate must have its exact certainty and a resolvable asset reference.
        // Do not turn missing/unsupported evidence into an invented component.
        val links = inventory.assets.flatMap { asset -> asset.evidence.map { link ->
            requireNotNull(findings[link.findingId]) { "Asset evidence refers to an unknown finding" }
            Triple(link.findingId, asset.id, link.certainty)
        } }
        val expected = inventory.findings.flatMap { finding -> candidates(finding.procedure.algorithm).map { (algorithm, certainty) ->
            Triple(finding.id, algorithm.id, certainty)
        } }
        require(links.toSet() == expected.toSet() && links.size == links.distinct().size &&
            inventory.assets.all { it.evidence.isNotEmpty() }) { "Cryptographic assets and normalized candidate evidence disagree" }
        val byFinding = links.groupBy({ it.first }, { it.second to it.third })

        val crypto = inventory.assets.sortedBy { it.id }.map { asset ->
            cryptoComponent(asset, findings, evidence)
        }
        val dependencyGraph = sortedMapOf<String, MutableSet<String>>()
        fun edge(from: String, to: String) {
            require(from != to) { "Self dependency is not a direct dependency" }
            dependencyGraph.getOrPut(from) { sortedSetOf() }.add(to)
        }
        fun softwareRef(reference: SoftwareReference): String = when (reference) {
            SoftwareReference.Application -> appRef
            is SoftwareReference.Artifact -> artifactRef(reference.provenance).also {
                require(it in groups) { "Dependency endpoint is not a supplied or evidenced artifact" }
            }
        }
        input.dependencies.forEach { edge(softwareRef(it.from), softwareRef(it.to)) }
        // A known referenced procedure can be represented as a dependency of its owning software.
        // Alternative/partial candidates are linked through evidence only, not asserted as direct
        // dependencies. No 'provides' edges: presence and invocation do not prove implementation.
        for ((findingId, assetId, certainty) in links) if (certainty == CandidateCertainty.KNOWN) {
            edge(artifactRef(findings.getValue(findingId).occurrence.artifact), assetId)
        }

        val properties = buildList {
            add(Property(CbomProperties.EVIDENCE_VERSION, when {
                inventory.findings.any { it.procedure.referenceDigests != null || it.procedure.algorithmSource is AlgorithmSource.Configuration } ||
                    occurrences.any { it.invocation.hasConfigurationFlow() } -> "6"
                occurrences.any { occurrence -> occurrence.invocation.arguments.any { it.evidence is ArgumentEvidence.Partial } || occurrence.invocation.analysisContexts().any {
                    it.dispatches.isNotEmpty() || it.rootKind != ContextRootKind.REFERENCE_SLICE
                } } -> "5"
                occurrences.any { occurrence -> occurrence.invocation.arguments.any { argument ->
                    val values = when (val evidence = argument.evidence) {
                        is ArgumentEvidence.Known -> setOf(evidence.value)
                        is ArgumentEvidence.Alternatives -> evidence.values
                        is ArgumentEvidence.Conditional -> evidence.values
                        is ArgumentEvidence.Partial -> evidence.values
                        else -> emptySet()
                    }
                    values.any { it is MetadataValue.Symbol || it is MetadataValue.TextList }
                } } -> "4"
                occurrences.any { occurrence -> occurrence.invocation.arguments.any { argument ->
                    argument.evidence is ArgumentEvidence.Conditional || argument.origins.any { it is ArgumentOrigin.ConfigurationRead }
                } } -> "3"
                occurrences.any { it.invocation.context != null } -> "2"
                else -> "1"
            }))
            add(Property(CbomProperties.EVIDENCE_SCOPE, "REFERENCED_ONLY"))
            // Even when explicit direct edges are supplied, completeness of the build graph is not asserted.
            add(Property(CbomProperties.DEPENDENCY_GRAPH, "partial"))
            for (pack in inventory.rulePacks.sortedWith(compareBy({ it.id }, { it.version })))
                add(Property(CbomProperties.RULE_PACK, evidence.json(evidence.rulePack(pack))))
            for (finding in inventory.findings.sortedBy { it.id })
                add(Property(CbomProperties.FINDING, evidence.json(evidence.finding(finding, byFinding[finding.id].orEmpty()))))
            for (value in inventory.unclassified.sortedBy { it.occurrence.id })
                add(Property(CbomProperties.UNCLASSIFIED, evidence.json(evidence.unclassified(value))))
            for (diagnostic in input.diagnostics.distinct().sortedWith(compareBy({ it.code }, { it.location }, { it.message })))
                add(Property(CbomProperties.DIAGNOSTIC, evidence.json(evidence.diagnostic(diagnostic))))
        }
        return Bom().apply {
            version = 1
            serialNumber = "urn:uuid:${input.serialNumber ?: UUID.randomUUID()}"
            metadata = Metadata().apply {
                component = application
                timestamp = input.timestamp?.let(Date::from)
            }
            components = (software + crypto).sortedBy { it.bomRef }
            dependencies = dependencyGraph.map { (ref, targets) -> Dependency(ref).apply {
                dependencies = targets.map(::Dependency)
            } }
            compositions = listOf(Composition().apply {
                aggregate = Composition.Aggregate.UNKNOWN
                // A flat classpath is not a complete direct-dependency graph.
                dependencies = (groups.keys + appRef).sorted().map(::BomReference)
            })
            this.properties = properties
        }
    }

    private fun softwareComponent(ref: String, provenances: List<ArtifactProvenance>, evidence: EvidenceJson,
                                  application: ComponentIdentity? = null): Component {
        val ordered = provenances.sortedBy { evidence.json(evidence.artifact(it)) }
        val representative = ordered.firstOrNull()
        val coordinates = application ?: representative?.component
        val type = when {
            application != null || ordered.any { it.role == ClasspathRole.APPLICATION } -> Component.Type.APPLICATION
            representative?.kind == "JDK_IMAGE" -> Component.Type.PLATFORM
            coordinates == null && representative?.kind == "JAR" -> Component.Type.FILE
            else -> Component.Type.LIBRARY
        }
        return Component().apply {
            bomRef = ref
            this.type = type
            group = coordinates?.group?.takeIf { it.isNotBlank() }
            name = coordinates?.name ?: when {
                representative?.kind == "JDK_IMAGE" -> "JDK runtime"
                else -> representative?.location?.substringAfterLast('/')?.substringAfterLast('\\')?.takeIf { it.isNotBlank() }
                    ?: "JVM artifact"
            }
            version = coordinates?.version ?: representative?.jdkRuntimeVersion
            (coordinates?.purl ?: representative?.component?.purl)?.let { supplied ->
                // The schema treats a PURL as a string; validate its syntax as well.
                try {
                    setPurl(PackageURL(supplied))
                } catch (_: MalformedPackageURLException) {
                    throw IllegalArgumentException("Invalid supplied Package URL")
                }
            }
            hashes = ordered.mapNotNull { it.sha256?.lowercase(Locale.ROOT) }.distinct().map { hash ->
                require(hash.matches(Regex("[0-9a-f]{64}"))) { "Invalid artifact SHA-256" }
                Hash(Hash.Algorithm.SHA_256, hash)
            }
            properties = ordered.map { Property(CbomProperties.ARTIFACT, evidence.json(evidence.artifact(it))) }
        }
    }

    private fun cryptoComponent(asset: CryptoAsset, findings: Map<String, CryptoFinding>, evidenceJson: EvidenceJson): Component {
        val algorithm = asset.algorithm
        val knownFindings = asset.evidence.filter { it.certainty == CandidateCertainty.KNOWN }.map { findings.getValue(it.findingId) }
        return Component().apply {
            type = Component.Type.CRYPTOGRAPHIC_ASSET
            bomRef = asset.id
            name = algorithm.name
            cryptoProperties = cryptoProperties(algorithm, knownFindings)
            properties = listOf(
                Property(CbomProperties.ALGORITHM, evidenceJson.json(evidenceJson.algorithm(algorithm))),
                Property(CbomProperties.CANDIDATE_CERTAINTIES, evidenceJson.json(asset.evidence.map { it.certainty.name }.distinct().sorted())),
            )
            evidence = Evidence().apply {
                occurrences = asset.evidence.sortedBy { it.findingId }.map { link ->
                    val finding = findings.getValue(link.findingId)
                    val source = finding.occurrence
                    val call = source.invocation
                    Occurrence().apply {
                        // One physical site may support multiple alternative assets, but native
                        // evidence bom-ref values must be globally unique.
                        bomRef = stableReference("evidence", asset.id, finding.id)
                        location = source.artifact.location?.let { "$it!/${source.classEntry}" } ?: source.classEntry
                        line = call.sourceLine?.takeIf { it >= 0 }
                        symbol = call.caller.toString()
                        // instructionIndex is an instruction ordinal, NOT an actual byte offset.
                        additionalContext = evidenceJson.json(record("findingId" to finding.id,
                            "occurrenceId" to source.id, "physicalOccurrenceId" to source.physicalId,
                            "context" to call.context?.let(evidenceJson::context), "artifactRef" to artifactRef(source.artifact),
                            "certainty" to link.certainty.name, "origin" to source.origin.name,
                            "instructionIndex" to call.instructionIndex, "sourceFile" to call.sourceFile,
                            "sourceLine" to call.sourceLine))
                    }
                }
            }
        }
    }

    private fun cryptoProperties(algorithm: CryptoAlgorithm, knownFindings: List<CryptoFinding>): CryptoProperties =
        CryptoProperties().apply {
            oid = algorithm.oid
            if (algorithm.primitive == CryptoPrimitive.PROTOCOL) {
                assetType = AssetType.PROTOCOL
                protocolProperties = ProtocolProperties().apply {
                    // Some valid 1.7 protocol enums are not yet represented by Core 13.1.0.
                    type = ProtocolType.values().firstOrNull { it.name == algorithm.family }
                        ?.takeUnless { it == ProtocolType.OTHER || it == ProtocolType.UNKNOWN }
                    version = algorithm.name.removePrefix(algorithm.family + " ")
                        .takeIf { it.matches(Regex("[0-9]+(?:\\.[0-9]+)*")) }
                }
            } else {
                assetType = AssetType.ALGORITHM
                algorithmProperties = AlgorithmProperties().apply {
                    primitive = when (algorithm.primitive) {
                        CryptoPrimitive.HASH -> Primitive.HASH
                        CryptoPrimitive.XOF -> Primitive.XOF
                        CryptoPrimitive.MAC -> Primitive.MAC
                        CryptoPrimitive.SIGNATURE -> Primitive.SIGNATURE
                        CryptoPrimitive.BLOCK_CIPHER -> Primitive.BLOCK_CIPHER
                        CryptoPrimitive.STREAM_CIPHER -> Primitive.STREAM_CIPHER
                        CryptoPrimitive.AEAD -> Primitive.AE
                        CryptoPrimitive.ASYMMETRIC_CIPHER -> Primitive.PKE
                        CryptoPrimitive.KEY_AGREEMENT -> Primitive.KEY_AGREE
                        CryptoPrimitive.KEY_ENCAPSULATION -> Primitive.KEM
                        CryptoPrimitive.KEY_DERIVATION -> Primitive.KDF
                        CryptoPrimitive.RANDOM_GENERATOR -> Primitive.DRBG.takeIf { algorithm.family == "DRBG" }
                        // A key-generation procedure or requested key family is not itself a
                        // primitive or an actual key material instance.
                        CryptoPrimitive.KEY_GENERATION, CryptoPrimitive.KEY_TYPE, CryptoPrimitive.PROTOCOL -> null
                    }
                    algorithmFamily = algorithm.family.takeIf { it in registry.families }
                    ellipticCurve = algorithm.curve?.takeIf { it in registry.curves }
                    parameterSetIdentifier = algorithm.parameterSet ?: algorithm.keySizeBits?.toString()
                        ?: algorithm.outputSizeBits?.takeIf { algorithm.primitive == CryptoPrimitive.HASH }?.toString()
                    mode = algorithm.mode?.let { value -> Mode.values().firstOrNull { it.name == value } }
                    padding = when (algorithm.padding) {
                        "NoPadding" -> Padding.RAW
                        "PKCS5Padding" -> Padding.PKCS5
                        "PKCS7Padding" -> Padding.PKCS7
                        "PKCS1-v1_5" -> Padding.PKCS1V15
                        "OAEP" -> Padding.OAEP
                        else -> null
                    }
                    cryptoFunctions = knownFindings.flatMap(::functions).distinct().sortedBy { it.name }
                }
            }
        }

    private fun functions(finding: CryptoFinding): List<CdxFunction> {
        if (finding.role != ProcedureRole.OPERATION) return emptyList()
        return finding.procedure.functions.mapNotNull { function -> when (function) {
            CryptoFunction.DIGEST -> CdxFunction.DIGEST
            CryptoFunction.MAC -> CdxFunction.TAG
            CryptoFunction.SIGN -> CdxFunction.SIGN
            CryptoFunction.VERIFY -> CdxFunction.VERIFY
            CryptoFunction.GENERATE_KEY, CryptoFunction.GENERATE_KEY_PAIR -> CdxFunction.KEYGEN
            CryptoFunction.DERIVE_KEY -> CdxFunction.KEYDERIVE
            CryptoFunction.RANDOM_GENERATION -> CdxFunction.GENERATE
            CryptoFunction.ENCAPSULATE -> CdxFunction.ENCAPSULATE
            CryptoFunction.DECAPSULATE -> CdxFunction.DECAPSULATE
            CryptoFunction.CIPHER_PROCESS -> when (operationMode(finding)) {
                "encrypt" -> CdxFunction.ENCRYPT
                "decrypt" -> CdxFunction.DECRYPT
                else -> null
            }
            // These have no exact native function, or alone do not prove a complete operation.
            else -> null
        } }
    }

    private fun operationMode(finding: CryptoFinding): String? {
        val parameters = finding.procedure.parameters + finding.correlation?.effectiveParameters.orEmpty().map { it.parameter }
        val directions = parameters.filter { it.role == ParameterRole.OPERATION_MODE }.map {
            ((it.evidence as? ArgumentEvidence.Known)?.value as? MetadataValue.Text)?.value ?: return null
        }.distinct()
        return directions.singleOrNull()
    }

    private data class Registry(val families: Set<String>, val curves: Set<String>)
    private val registry: Registry by lazy {
        // Use the exact registry enum shipped with the pinned schema, not a network request or
        // arbitrary family strings. Unsupported values survive in the canonical property.
        val definitions = requireNotNull(CycloneDxSchema::class.java.getResourceAsStream("/cryptography-defs.schema.json"))
            .use { mapper.readTree(it).path("definitions") }
        fun enumValues(name: String): Set<String> = definitions.path(name).path("enum").map { it.asText() }.toSet()
            .also { require(it.isNotEmpty()) { "Missing CycloneDX registry enum $name" } }
        Registry(enumValues("algorithmFamiliesEnum"), enumValues("ellipticCurvesEnum"))
    }
}

private fun Invocation.hasConfigurationFlow(): Boolean =
    producedObject?.kind == ObjectIdentityKind.CONFIGURED_RESULT || receiverState.hasConfiguredResult() ||
        arguments.any { it.orderedObjects != null || it.objectState.hasConfiguredResult() }

private fun ObjectStateEvidence?.hasConfiguredResult(): Boolean =
    this?.candidates?.any { it.identity.kind == ObjectIdentityKind.CONFIGURED_RESULT } == true

private fun candidates(value: AlgorithmEvidence): List<Pair<CryptoAlgorithm, CandidateCertainty>> = when (value) {
    is AlgorithmEvidence.Known -> listOf(value.algorithm to CandidateCertainty.KNOWN)
    is AlgorithmEvidence.Alternatives -> value.algorithms.map { it to CandidateCertainty.ALTERNATIVE }
    is AlgorithmEvidence.Partial -> value.algorithms.map { it to CandidateCertainty.PARTIAL }
    is AlgorithmEvidence.Unresolved -> emptyList()
}

private fun sameCoordinates(first: ComponentIdentity, second: ComponentIdentity) =
    first.group == second.group && first.name == second.name && first.version == second.version

private fun artifactRef(value: ArtifactProvenance): String = stableReference("artifact", value.kind,
    value.sha256?.lowercase(Locale.ROOT), value.component?.group, value.component?.name,
    value.component?.version, value.component?.purl, value.jdkRuntimeVersion,
    // When no content identity exists, use the location to avoid conflating unrelated artifacts.
    value.location.takeIf { value.sha256 == null && value.component == null && value.jdkRuntimeVersion == null })

private fun stableReference(namespace: String, vararg fields: String?): String {
    val digest = MessageDigest.getInstance("SHA-256")
    for (field in arrayOf("v1", namespace, *fields)) {
        val bytes = field?.toByteArray(Charsets.UTF_8)
        digest.update(ByteBuffer.allocate(4).putInt(bytes?.size ?: -1).array())
        if (bytes != null) digest.update(bytes)
    }
    return "$namespace:v1:${HexFormat.of().formatHex(digest.digest())}"
}
