package net.codesup.cbom.export

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.node.ObjectNode
import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import org.cyclonedx.Version
import org.cyclonedx.parsers.JsonParser
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.util.UUID
import kotlin.test.*

class CycloneDxExporterTest {
    private val exporter = CycloneDxExporter()
    private val mapper = ObjectMapper()
    private val application = ComponentIdentity("example", "example-app", "1", "pkg:maven/example/example-app@1")

    @Test
    fun `empty input still produces a valid application BOM and no invented assets`() {
        val input = CbomExportInput(application, CryptoInventory())
        val json = exporter.generate(input)
        assertTrue(JsonParser().validate(json, Version.VERSION_17).isEmpty())
        val doc = mapper.readTree(json)
        assertEquals("CycloneDX", doc.path("bomFormat").asText())
        assertEquals("1.7", doc.path("specVersion").asText())
        assertEquals("application", doc.at("/metadata/component/type").asText())
        assertEquals(application.purl, doc.at("/metadata/component/purl").asText())
        assertEquals(0, doc.path("components").size())
        assertEquals(0, doc.path("dependencies").size())
        assertFalse(doc.path("metadata").has("timestamp"))

        val first = doc as ObjectNode
        val second = mapper.readTree(exporter.generate(input)) as ObjectNode
        val serialPattern = Regex("urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
        val firstSerial = first.remove("serialNumber")
        val secondSerial = second.remove("serialNumber")
        assertTrue(serialPattern.matches(firstSerial?.asText().orEmpty()))
        assertTrue(serialPattern.matches(secondSerial?.asText().orEmpty()))
        assertNotEquals(firstSerial, secondSerial)
        assertEquals(first, second)
    }

    @Test
    fun `alternative-only and partial candidates retain specificity without definite relations or functions`() {
        val artifact = ArtifactProvenance("JAR", "/fixture/app.jar", "a".repeat(64), application, ClasspathRole.APPLICATION)
        val supported = CryptoAlgorithm("SHA-384", "SHA-2", CryptoPrimitive.HASH, outputSizeBits = 384)
        val custom = CryptoAlgorithm("Custom-Hash", "CUSTOM-UNREGISTERED-FAMILY", CryptoPrimitive.HASH,
            curve = "custom/unknown-curve")
        val alternatives = finding(artifact, 1, AlgorithmEvidence.Alternatives(setOf(custom, supported)))
        val partial = finding(artifact, 2, AlgorithmEvidence.Partial(setOf(supported), UnresolvedReason.UNKNOWN_ARGUMENT))
        val unresolved = finding(artifact, 3, AlgorithmEvidence.Unresolved(UnresolvedReason.NOT_DISCLOSED))
        val inventory = CryptoInventory(listOf(
            CryptoAsset(custom, listOf(AssetEvidence(alternatives.id, CandidateCertainty.ALTERNATIVE))),
            CryptoAsset(supported, listOf(AssetEvidence(alternatives.id, CandidateCertainty.ALTERNATIVE),
                AssetEvidence(partial.id, CandidateCertainty.PARTIAL))),
        ), listOf(alternatives, partial, unresolved))
        val input = CbomExportInput(application, inventory, listOf(artifact))
        val json = exporter.generate(input)
        assertTrue(JsonParser().validate(json, Version.VERSION_17).isEmpty())
        val doc = mapper.readTree(json)
        assertEquals(0, doc.path("dependencies").size())
        val assets = doc.path("components").toList()
        assertEquals(2, assets.size)
        assertTrue(assets.all { !it.at("/cryptoProperties/algorithmProperties").has("cryptoFunctions") })
        assertTrue(assets.all { "KNOWN" !in payloads(it, CbomProperties.CANDIDATE_CERTAINTIES).single().map { v -> v.asText() } })
        val customAsset = assets.single { it.path("name").asText() == "Custom-Hash" }
        assertFalse(customAsset.at("/cryptoProperties/algorithmProperties").has("algorithmFamily"))
        assertFalse(customAsset.at("/cryptoProperties/algorithmProperties").has("ellipticCurve"))
        assertEquals(custom.family, payloads(customAsset, CbomProperties.ALGORITHM).single().path("family").asText())
        val records = payloads(doc, CbomProperties.FINDING).associateBy { it.path("id").asText() }
        assertEquals(setOf(alternatives.id, partial.id, unresolved.id), records.keys)
        assertEquals("ALTERNATIVES", records.getValue(alternatives.id).at("/algorithm/status").asText())
        assertEquals("PARTIAL", records.getValue(partial.id).at("/algorithm/status").asText())
        val unknown = records.getValue(unresolved.id)
        assertEquals("NOT_DISCLOSED", unknown.at("/algorithm/reason").asText())
        assertEquals(0, unknown.path("candidateAssets").size())
        val evidence = unknown.at("/occurrence/invocation/arguments/0/evidence")
        assertEquals("NOT_DISCLOSED", evidence.path("status").asText())
        assertFalse(evidence.has("value"))
        val occurrences = assets.flatMap { it.at("/evidence/occurrences").toList() }
        assertEquals(3, occurrences.size)
        assertEquals(3, occurrences.map { it.path("bom-ref").asText() }.distinct().size)
        assertEquals(setOf("ALTERNATIVE", "PARTIAL"), occurrences.map {
            mapper.readTree(it.path("additionalContext").asText()).path("certainty").asText()
        }.toSet())
        assertTrue(occurrences.none { it.has("offset") })
    }

    @Test
    fun `validated file replacement is atomic and invalid inputs do not replace an existing BOM`(@TempDir temp: Path) {
        val input = CbomExportInput(application, CryptoInventory(),
            timestamp = Instant.parse("2026-01-01T00:00:00Z"),
            serialNumber = UUID.fromString("12345678-1234-1234-1234-123456789abc"))
        val file = temp.resolve("reports/cbom.json")
        assertEquals(file, exporter.write(input, file))
        val original = Files.readString(file)
        assertTrue(exporter.validate(original).isEmpty())
        assertEquals("urn:uuid:12345678-1234-1234-1234-123456789abc", mapper.readTree(original).path("serialNumber").asText())
        assertEquals(original, exporter.generate(input))
        val invalidArtifact = ArtifactProvenance("JAR", "/fixture/bad.jar", "invalid-sha")
        assertFailsWith<IllegalArgumentException> { exporter.write(input.copy(artifacts = listOf(invalidArtifact)), file) }
        assertEquals(original, Files.readString(file))
        assertEquals(listOf(file), Files.list(file.parent).use { it.toList() })

        val invalid = mapper.readTree(original) as ObjectNode
        (invalid.at("/metadata/component") as ObjectNode).put("type", "not-a-cyclonedx-component-type")
        val badJson = mapper.writeValueAsString(invalid)
        assertTrue(JsonParser().validate(badJson, Version.VERSION_17).isNotEmpty())
        assertTrue(exporter.validate(badJson).isNotEmpty())
        assertTrue(exporter.validate(original.replace("\"1.7\"", "\"1.6\"")).isNotEmpty())
        assertTrue(exporter.validate(original + "{}").isNotEmpty())
        assertTrue(exporter.validate("{not JSON}").isNotEmpty())
    }

    @Test
    fun `software relationships are explicit and unknown endpoints and inconsistent inventory are rejected`() {
        val library = ArtifactProvenance("JAR", "/fixture/lib.jar", "b".repeat(64),
            ComponentIdentity("example", "lib", "1", "pkg:maven/example/lib@1"), ClasspathRole.PROVIDED)
        val directory = ArtifactProvenance("CLASS_DIRECTORY", "/fixture/classes", "c".repeat(64))
        val input = CbomExportInput(application, CryptoInventory(), listOf(library, directory),
            dependencies = listOf(SoftwareDependency(SoftwareReference.Application, SoftwareReference.Artifact(library))))
        val doc = mapper.readTree(exporter.generate(input))
        val lib = doc.path("components").single { it.path("name").asText() == "lib" }
        val dir = doc.path("components").single { it.path("name").asText() == "classes" }
        assertEquals(library.component?.purl, lib.path("purl").asText())
        assertEquals("PROVIDED", payloads(lib, CbomProperties.ARTIFACT).single().path("role").asText())
        assertEquals("class-directory-entries", payloads(dir, CbomProperties.ARTIFACT).single().path("hashScope").asText())
        val edge = doc.path("dependencies").single()
        assertEquals(doc.at("/metadata/component/bom-ref").asText(), edge.path("ref").asText())
        assertEquals(listOf(lib.path("bom-ref").asText()), edge.path("dependsOn").map { it.asText() })
        assertFalse(edge.has("provides"))
        val completeness = doc.path("compositions").single()
        assertEquals("unknown", completeness.path("aggregate").asText())
        assertEquals(listOf(lib, dir, doc.at("/metadata/component")).map { it.path("bom-ref").asText() }.toSet(),
            completeness.path("dependencies").map { it.asText() }.toSet())
        val absent = library.copy(sha256 = "d".repeat(64))
        assertFailsWith<IllegalArgumentException> {
            exporter.generate(input.copy(dependencies = listOf(SoftwareDependency(SoftwareReference.Application, SoftwareReference.Artifact(absent)))))
        }
        val algorithm = CryptoAlgorithm("SHA-256", "SHA-2", CryptoPrimitive.HASH)
        assertFailsWith<IllegalArgumentException> {
            exporter.generate(input.copy(inventory = CryptoInventory(findings = listOf(finding(library, 1, AlgorithmEvidence.Known(algorithm))))))
        }
        assertFailsWith<IllegalArgumentException> {
            exporter.generate(input.copy(application = application.copy(purl = "not-a-package-url")))
        }
    }

    private fun finding(artifact: ArtifactProvenance, index: Int, algorithm: AlgorithmEvidence): CryptoFinding {
        val caller = MethodSignature("fixture/App", "run", "()V")
        val invoked = MethodSignature("fixture/Api", "digest", "(Ljava/lang/String;)V")
        val invocation = Invocation(caller, index, "App.java", 10, invoked, InvocationKind.STATIC,
            ApiMatch(invoked, setOf("fixture-api")), listOf(InvocationArgument(0, "Ljava/lang/String;", ArgumentEvidence.NotDisclosed)),
            methodEntryReachable = true)
        val occurrence = CryptoOccurrence(artifact, "fixture/App.class", invocation, OccurrenceOrigin.CLIENT_REFERENCE)
        return CryptoFinding(occurrence.copy(clientEntryPointIds = setOf(occurrence.id)),
            RuleReference(RulePackInfo("fixture", "1", emptyList()), "digest", "fixture contract"),
            CryptoService.DIGEST, ProcedureRole.OPERATION,
            ProcedureNormalization(algorithm, AlgorithmSource.ApiType(invoked.owner), functions = setOf(CryptoFunction.DIGEST)))
    }

    private fun payloads(node: JsonNode, name: String) = node.path("properties")
        .filter { it.path("name").asText() == name }.map { mapper.readTree(it.path("value").asText()) }
}
