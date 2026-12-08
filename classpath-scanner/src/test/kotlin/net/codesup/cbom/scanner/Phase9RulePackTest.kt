package net.codesup.cbom.scanner

import com.fasterxml.jackson.databind.ObjectMapper
import net.codesup.cbom.analysis.*
import net.codesup.cbom.cache.CacheKind
import net.codesup.cbom.cache.PersistentAnalysisCache
import net.codesup.cbom.export.CbomExportInput
import net.codesup.cbom.export.CbomProperties
import net.codesup.cbom.export.CycloneDxExporter
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.CanonicalAlgorithms
import net.codesup.cbom.rules.CryptoRulePack
import org.cyclonedx.Version
import org.cyclonedx.parsers.JsonParser
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.io.TempDir
import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassVisitor
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarFile
import javax.tools.ToolProvider
import kotlin.test.*

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class Phase9RulePackTest {
    companion object {
        // The compiled fixture and its lazy scan are shared by all methods; the directory
        // must survive individual test-method cleanup so the cache test can rescan it.
        @TempDir @JvmField var fixtureDirectory: Path? = null
    }
    private val temp get() = requireNotNull(fixtureDirectory)
    private val application = ComponentIdentity("example", "phase9", "1", "pkg:maven/example/phase9@1")
    private val runtime = System.getProperty("cbom.phase9.runtime").split(File.pathSeparator).map(Path::of)
    private val components = System.getProperty("cbom.phase9.components").lineSequence().filter(String::isNotBlank).associate { line ->
        val (path, group, name, version) = line.split('\t')
        Path.of(path) to ComponentIdentity(group, name, version)
    }
    private val dependencies = runtime.map { ClasspathEntry(it, components.getValue(it), ClasspathRole.RUNTIME_DEPENDENCY) }
    private val classes by lazy {
        val source = temp.resolve("Phase9Fixture.java")
        javaClass.getResourceAsStream("/phase9/Phase9Fixture.java")!!.use { Files.copy(it, source) }
        val output = Files.createDirectories(temp.resolve("classes"))
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler())
        assertEquals(0, compiler.run(null, null, null, "-g", "-parameters", "-classpath",
            runtime.joinToString(File.pathSeparator), "-d", output.toString(), source.toString()))
        output
    }
    private val input by lazy { Classpath(listOf(ClasspathEntry(classes, application, ClasspathRole.APPLICATION)) + dependencies) }
    private val plan by lazy { CryptoLibraryIdentification.identify(input, boundary = AnalysisBoundary(clientArtifacts = setOf(classes),
        trace = ImplementationTraceOptions(maxDepth = 5, maxMethods = 500, traceJdkBodies = false))) }
    private val scan by lazy { ClasspathScanner().scan(plan) }
    private val findings get() = scan.cryptoInventory.findings.filter { it.occurrence.origin == OccurrenceOrigin.CLIENT_REFERENCE }

    @Test
    fun `all phase 9 rules refer to real public declarations in resolved artifacts and JDK`() {
        val packs = StandardCryptoKnowledgeBase.packs.filter { it.info.id in setOf("jsse", "bouncycastle-pqc", "tink", "santuario", "santuario-stax", "jdk-xml-dsig", "nimbus-jose", "jjwt") }
        assertEquals(8, packs.size)
        val missing = packs.flatMap { pack -> missingDeclarations(pack) }
        assertTrue(missing.isEmpty(), missing.joinToString("\n"))
    }

    @Test
    fun `identify new targets from resolved component metadata and never seed discovery inside them`() {
        val complete = CryptoLibraryIdentification.identify(input)
        val groups = complete.identifiedLibraries.map { it.component!!.group }.toSet()
        assertTrue(groups.containsAll(setOf("org.bouncycastle", "org.apache.santuario", "com.google.crypto.tink", "com.nimbusds", "io.jsonwebtoken")))
        assertTrue(complete.identifiedLibraries.any { it.component!!.name == "jjwt-impl" })
        assertTrue(complete.searchScope.entries.none { it in complete.identifiedLibraries })
        assertTrue(complete.searchScope.entries.any { it == input.entries.first() })
        assertTrue(complete.searchScope.entries.any { it.component?.group == "com.google.protobuf" || it.component?.group == "org.slf4j" })
        assertTrue(scan.occurrences.isNotEmpty())
        assertTrue(scan.occurrences.all { it.artifact.entry.path == classes })
        val roots = scan.cryptoInventory.findings.filter { it.occurrence.origin == OccurrenceOrigin.CLIENT_REFERENCE }.map { it.occurrence.id }.toSet() +
            scan.cryptoInventory.unclassified.filter { it.occurrence.origin == OccurrenceOrigin.CLIENT_REFERENCE }.map { it.occurrence.id }
        val traced = scan.cryptoInventory.findings.filter { it.occurrence.origin == OccurrenceOrigin.REACHED_IMPLEMENTATION }
        assertTrue(traced.isNotEmpty())
        assertTrue(traced.all { it.occurrence.clientEntryPointIds.isNotEmpty() && it.occurrence.clientEntryPointIds.all { id -> id in roots } })
    }

    @Test
    fun `JSSE recognizes protocol and cipher suite lists and correlates distinct config slots without claiming negotiation`() {
        val rows = rows("tls", "jsse")
        val protocols = rows.single { it.method == "setEnabledProtocols" }
        assertEquals(ArgumentEvidence.Known(MetadataValue.TextList(listOf("TLSv1.3", "TLSv1.2"))), protocols.procedure.parameters.single().evidence)
        assertEquals(setOf("TLS 1.2", "TLS 1.3"), assertIs<AlgorithmEvidence.Alternatives>(protocols.procedure.algorithm).algorithms.map { it.name }.toSet())
        assertTrue(protocols.occurrence.invocation.arguments.single().origins.count { it is ArgumentOrigin.Literal } >= 2)
        val suites = rows.single { it.method == "setEnabledCipherSuites" }
        assertEquals(ArgumentEvidence.Known(MetadataValue.TextList(listOf("TLS_AES_128_GCM_SHA256"))), suites.procedure.parameters.single().evidence)
        val handshake = rows.single { it.method == "beginHandshake" }
        assertIs<AlgorithmEvidence.Unresolved>(handshake.procedure.algorithm)
        assertEquals(setOf("protocol", "cipherSuites", "clientMode"), handshake.correlation!!.effectiveParameters.map { it.parameter.role.name }.toSet())
        assertTrue(rows.any { it.method == "setNamedGroups" && it.procedure.parameters.single().evidence is ArgumentEvidence.Known })
        assertEquals(listOf(ArgumentEvidence.Unknown, ArgumentEvidence.NotDisclosed, ArgumentEvidence.Unknown), rows("tlsUnknown", "jsse").map { it.procedure.parameters.single().evidence })
    }

    @Test
    fun `BC PQC differentiates parameter set evidence from algorithm family and preserves conditional alternatives`() {
        val rows = rows("pqc", "bouncycastle-pqc")
        val mlkem = rows.single { it.owner.endsWith("MLKEMKeyGenerationParameters") }
        assertEquals("ML-KEM-768", assertIs<AlgorithmEvidence.Known>(mlkem.procedure.algorithm).algorithm.name)
        val source = assertIs<AlgorithmSource.Argument>(mlkem.procedure.algorithmSource).argument
        val symbol = assertIs<MetadataValue.Symbol>(assertIs<ArgumentEvidence.Known>(source.evidence).value)
        assertEquals("ml_kem_768", symbol.field.name)
        assertTrue(source.origins.any { it is ArgumentOrigin.Field && it.signature == symbol.field })
        val mldsa = rows.single { it.owner.endsWith("MLDSAKeyGenerationParameters") }
        assertEquals(setOf("ML-DSA-44", "ML-DSA-65"), assertIs<AlgorithmEvidence.Alternatives>(mldsa.procedure.algorithm).algorithms.map { it.name }.toSet())
        val slhdsa = rows.single { it.owner.endsWith("SLHDSAKeyGenerationParameters") }
        assertEquals("SLH-DSA-SHA2-128s", assertIs<AlgorithmEvidence.Known>(slhdsa.procedure.algorithm).algorithm.name)
        val generate = rows.single { it.method == "generateKeyPair" }
        assertEquals("ML-KEM", assertIs<AlgorithmEvidence.Known>(generate.procedure.algorithm).algorithm.name)
        assertTrue(generate.correlation!!.effectiveParameters.any { it.parameter.role == ParameterRole.PARAMETER_SET &&
            it.parameter.evidence == ArgumentEvidence.Known(MetadataValue.Text("ML-KEM-768")) })
        assertTrue(rows.any { CryptoFunction.ENCAPSULATE in it.procedure.functions })
        assertTrue(rows.any { CryptoFunction.DECAPSULATE in it.procedure.functions })
        assertTrue(rows.any { CryptoFunction.SIGN in it.procedure.functions })
        assertTrue(rows.any { CryptoFunction.VERIFY in it.procedure.functions })
        assertTrue(rows("pqcUnknown", "bouncycastle-pqc").all { it.procedure.algorithm is AlgorithmEvidence.Unresolved })
    }

    @Test
    fun `JCA PQC provider names and documented parameter spec symbols normalize consistently`() {
        val rows = rows("pqcJca", "jdk-jca-jce")
        val signatures = rows.filter { it.owner == "java/security/Signature" }
        assertEquals(listOf("SLH-DSA-SHA2-128s", "HashML-DSA-65-SHA-512"), signatures.map { assertIs<AlgorithmEvidence.Known>(it.procedure.algorithm).algorithm.name })
        val generators = rows.filter { it.method == "generateKeyPair" }
        assertEquals(listOf("ML-KEM", "ML-DSA-65"), generators.map { assertIs<AlgorithmEvidence.Known>(it.procedure.algorithm).algorithm.name })
        assertEquals(listOf("ML-KEM-512", "ML-DSA-65"), generators.map { finding ->
            val parameter = finding.correlation!!.effectiveParameters.single { it.parameter.role == ParameterRole.PARAMETER_SET }.parameter
            assertIs<MetadataValue.Symbol>(assertIs<ArgumentEvidence.Known>(parameter.sourceArgument!!.evidence).value)
            assertIs<MetadataValue.Text>(assertIs<ArgumentEvidence.Known>(parameter.evidence).value).value
        })
    }

    @Test
    fun `Tink resolves named and typed parameters without inferring an algorithm for external primitives`() {
        val rows = rows("tink", "tink")
        val template = rows.single { it.method == "get" }
        assertEquals(CanonicalAlgorithms.aesGcm(128), assertIs<AlgorithmEvidence.Known>(template.procedure.algorithm).algorithm)
        val generated = rows.filter { it.method == "generateNew" }
        assertEquals(CanonicalAlgorithms.aesGcm(256), assertIs<AlgorithmEvidence.Known>(generated[0].procedure.algorithm).algorithm)
        assertEquals(setOf(CanonicalAlgorithms.aesGcm(128), CanonicalAlgorithms.aesGcm(256)), assertIs<AlgorithmEvidence.Alternatives>(generated[1].procedure.algorithm).algorithms)
        assertEquals(CanonicalAlgorithms.hmac("SHA-256"), assertIs<AlgorithmEvidence.Known>(generated[2].procedure.algorithm).algorithm)
        assertEquals(ArgumentEvidence.Known(MetadataValue.Integer(128)), generated[2].procedure.parameters.single { it.role == ParameterRole.TAG_SIZE }.evidence)
        val operation = rows.single { it.method == "encrypt" }
        assertIs<AlgorithmEvidence.Unresolved>(operation.procedure.algorithm)
        assertTrue(CryptoFunction.CIPHER_PROCESS in operation.procedure.functions)
        assertTrue(rows("tinkUnknown", "tink").all { it.procedure.algorithm is AlgorithmEvidence.Unresolved })
    }

    @Test
    fun `Santuario normalizes only the algorithm URI position and links signature and cipher operations`() {
        val rows = rows("xml", "santuario")
        val signature = rows.single { it.owner.endsWith("/XMLSignature") && it.method == "<init>" }
        assertEquals(CanonicalAlgorithms.rsaPkcs1Signature("SHA-256"), assertIs<AlgorithmEvidence.Known>(signature.procedure.algorithm).algorithm)
        assertEquals(ArgumentEvidence.NotDisclosed, signature.occurrence.invocation.arguments[1].evidence)
        assertEquals(CanonicalAlgorithms.hash("SHA-256"), assertIs<AlgorithmEvidence.Known>(rows.single { it.method == "addDocument" }.procedure.algorithm).algorithm)
        val sign = rows.single { it.method == "sign" }
        assertEquals(CanonicalAlgorithms.rsaPkcs1Signature("SHA-256"), assertIs<AlgorithmEvidence.Known>(sign.procedure.algorithm).algorithm)
        assertIs<AlgorithmSource.Receiver>(sign.procedure.algorithmSource)
        assertEquals("SHA-256", assertIs<AlgorithmEvidence.Known>(sign.procedure.referenceDigests!!.single().algorithm).algorithm.name)
        val cipher = rows.single { it.method == "doFinal" }
        assertEquals(CanonicalAlgorithms.aesGcm(128), assertIs<AlgorithmEvidence.Known>(cipher.procedure.algorithm).algorithm)
        assertTrue(cipher.correlation!!.effectiveParameters.any { it.parameter.evidence == ArgumentEvidence.Known(MetadataValue.Text("encrypt")) })
        assertTrue(rows("xmlUnknown", "santuario").all { it.procedure.algorithm is AlgorithmEvidence.Unresolved })
    }

    @Test
    fun `DOM references are additive and escapes invalidate the proof of current configuration`() {
        val rows = rows("xmlDomReferences", "santuario")
        val additions = rows.filter { it.method == "addDocument" }
        for (operation in rows.filter { it.method in setOf("sign", "checkSignatureValue") }) {
            val references = requireNotNull(operation.procedure.referenceDigests)
            assertEquals(listOf(0, 1), references.map { it.index })
            assertEquals("SHA-256", assertIs<AlgorithmEvidence.Known>(references[0].algorithm).algorithm.name)
            assertEquals(setOf("SHA-384", "SHA-512"),
                assertIs<AlgorithmEvidence.Alternatives>(references[1].algorithm).algorithms.map { it.name }.toSet())
            assertEquals(setOf(additions.first().id), references[0].sources.map { it.sourceFindingId }.toSet())
            assertEquals(additions.drop(1).map { it.id }.toSet(), references[1].sources.map { it.sourceFindingId }.toSet())
        }
        val uncertain = rows("xmlDomUncertain", "santuario")
        assertEquals("SHA-1", assertIs<AlgorithmEvidence.Known>(uncertain.single { it.method == "addDocument" }.procedure.algorithm).algorithm.name)
        assertTrue(uncertain.filter { it.role == ProcedureRole.OPERATION }.all { it.procedure.referenceDigests == null })
        val escaped = rows("xmlDomEscape", "santuario").filter { it.role == ProcedureRole.OPERATION }
        assertEquals(6, escaped.size)
        for (operation in escaped) {
            assertIs<AlgorithmEvidence.Partial>(operation.procedure.algorithm)
            assertNull(operation.procedure.referenceDigests)
        }
    }

    @Test
    fun `streaming XML configurations stay separate with replacements provenance and opaque inbound operations`() {
        val rows = rows("xmlStax", "santuario-stax")
        val signature = rows.single { it.method == "setSignatureAlgorithm" }
        assertEquals(CanonicalAlgorithms.rsaPkcs1Signature("SHA-256"), assertIs<AlgorithmEvidence.Known>(signature.procedure.algorithm).algorithm)
        val digests = rows.filter { it.method == "setSignatureDigestAlgorithm" }
        assertEquals(2, digests.size)
        assertEquals(setOf("SHA-384", "SHA-512"), assertIs<AlgorithmEvidence.Alternatives>(digests.last().procedure.algorithm).algorithms.map { it.name }.toSet())
        val actions = rows.filter { it.method == "addAction" }
        assertEquals(listOf("SIGNATURE", "ENCRYPTION"), actions.map {
            assertIs<MetadataValue.Text>(assertIs<ArgumentEvidence.Known>(it.procedure.parameters.single().evidence).value).value
        })
        assertTrue(actions.all { it.occurrence.invocation.arguments.single().evidence is ArgumentEvidence.Known })
        assertEquals(CanonicalAlgorithms.aesGcm(128),
            assertIs<AlgorithmEvidence.Known>(rows.single { it.method == "setEncryptionSymAlgorithm" }.procedure.algorithm).algorithm)
        val transport = rows.single { it.method == "setEncryptionKeyTransportAlgorithm" }
        assertEquals("RSA-OAEP", assertIs<AlgorithmEvidence.Known>(transport.procedure.algorithm).algorithm.name)
        val mgf = rows.single { it.method == "setEncryptionKeyTransportMGFAlgorithm" }
        assertEquals(ArgumentEvidence.Known(MetadataValue.Text("MGF1-SHA-256")), mgf.procedure.parameters.single().evidence)
        assertIs<AlgorithmEvidence.Unresolved>(mgf.procedure.algorithm)
        val part = rows.single { it.owner.endsWith("/SecurePart") && it.method == "<init>" }
        assertEquals("SHA-384", assertIs<AlgorithmEvidence.Known>(part.procedure.algorithm).algorithm.name)
        assertEquals(ArgumentEvidence.NotDisclosed, part.occurrence.invocation.arguments.first().evidence)
        val transforms = rows.single { it.method == "setTransforms" }
        assertEquals(ArgumentEvidence.Known(MetadataValue.TextList(listOf("http://www.w3.org/2001/10/xml-exc-c14n#"))),
            transforms.procedure.parameters.single().evidence)
        val addPart = rows.single { it.method == "addSignaturePart" }
        assertEquals(transforms.id, addPart.correlation!!.arguments.getValue(0).candidates.single().definiteParameters.single().sourceFindingId)
        val factory = rows.single { it.method == "getOutboundXMLSec" }
        val propertyState = factory.correlation!!.arguments.getValue(0).candidates.single()
        assertFalse(propertyState.invalidated)
        assertTrue(propertyState.definiteParameters.map { it.parameter.role.name }.toSet().containsAll(
            setOf("signatureAlgorithm", "signatureDigestAlgorithm", "contentEncryption", "keyTransportAlgorithm",
                "keyTransportDigest", "maskGenerationAlgorithm", "canonicalizationMethod")))
        assertEquals(digests.last().id, propertyState.definiteParameters.single { it.parameter.role.name == "signatureDigestAlgorithm" }.sourceFindingId)
        val outbound = rows.single { it.method == "processOutMessage" }
        assertEquals(factory.id, outbound.correlation!!.receiver!!.candidates.single().creation.calls.single().findingId)
        assertEquals(ArgumentEvidence.NotDisclosed, outbound.occurrence.invocation.arguments[1].evidence)
        assertEquals("RSA-PKCS1-1.5-SHA-256", assertIs<AlgorithmEvidence.Known>(outbound.procedure.algorithm).algorithm.name)
        assertEquals(setOf(ConfigurationPath(signature.id, listOf(factory.id))),
            assertIs<AlgorithmSource.Configuration>(outbound.procedure.algorithmSource).sources)
        val configuredDigest = requireNotNull(outbound.procedure.referenceDigests).single()
        assertEquals("SHA-384", assertIs<AlgorithmEvidence.Known>(configuredDigest.algorithm).algorithm.name)
        assertEquals(setOf(ConfigurationPath(part.id, listOf(addPart.id, factory.id))), configuredDigest.sources)
        assertTrue(outbound.procedure.functions.isEmpty())
        assertIs<AlgorithmEvidence.Unresolved>(rows.single { it.method == "processInMessage" }.procedure.algorithm)
        val unknown = rows("xmlStaxUnknown", "santuario-stax").filter { it.method == "setSignatureAlgorithm" }
        assertIs<AlgorithmEvidence.Unresolved>(unknown[0].procedure.algorithm)
        assertEquals(ArgumentEvidence.NotDisclosed, unknown[1].occurrence.invocation.arguments.single().evidence)
        assertTrue(unknown[2].procedure.algorithm is AlgorithmEvidence.Partial || unknown[2].procedure.algorithm is AlgorithmEvidence.Unresolved)
    }

    @Test
    fun `StAX signing uses copied settings and ordered explicit or inherited digests without claiming execution`() {
        val rows = rows("xmlStaxMultipleParts", "santuario-stax")
        val outbound = rows.single { it.method == "processOutMessage" }
        assertEquals("RSA-PKCS1-1.5-SHA-256", assertIs<AlgorithmEvidence.Known>(outbound.procedure.algorithm).algorithm.name)
        val references = requireNotNull(outbound.procedure.referenceDigests)
        assertEquals(listOf("SHA-384", "SHA-256"), references.map { assertIs<AlgorithmEvidence.Known>(it.algorithm).algorithm.name })
        val factory = rows.single { it.method == "getOutboundXMLSec" }
        assertEquals(setOf(ConfigurationPath(rows.single { it.method == "setDigestMethod" }.id,
            listOf(rows.first { it.method == "addSignaturePart" }.id, factory.id))), references[0].sources)
        assertEquals(setOf(ConfigurationPath(rows.single { it.method == "setSignatureDigestAlgorithm" }.id,
            listOf(rows.last { it.method == "addSignaturePart" }.id, factory.id))), references[1].sources)
        assertTrue(outbound.procedure.functions.isEmpty())
        val escaped = rows("xmlStaxPartEscape", "santuario-stax").single { it.method == "processOutMessage" }
        assertIs<AlgorithmEvidence.Partial>(escaped.procedure.algorithm)
        assertNull(escaped.procedure.referenceDigests)
        assertTrue(escaped.procedure.functions.isEmpty())
    }

    @Test
    fun `direct StAX engine construction retains live settings and branch-specific digest overrides`() {
        val rows = rows("xmlStaxLiveProperties", "santuario-stax")
        val outbound = rows.single { it.method == "processOutMessage" }
        assertEquals("RSA-PKCS1-1.5-SHA-512", assertIs<AlgorithmEvidence.Known>(outbound.procedure.algorithm).algorithm.name)
        val digest = requireNotNull(outbound.procedure.referenceDigests).single()
        assertEquals(setOf("SHA-256", "SHA-384"),
            assertIs<AlgorithmEvidence.Alternatives>(digest.algorithm).algorithms.map { it.name }.toSet())
        assertEquals(rows.filter { it.method in setOf("setDigestMethod", "setSignatureDigestAlgorithm") }.map { it.id }.toSet(),
            digest.sources.map { it.sourceFindingId }.toSet())
    }

    @Test
    fun `Java XML signatures normalize algorithm factories and keep runtime XML verification unresolved`() {
        val rows = rows("xmlJdk", "jdk-xml-dsig")
        val signature = rows.filter { it.method == "newSignatureMethod" }
        assertEquals(CanonicalAlgorithms.rsaPkcs1Signature("SHA-256"), assertIs<AlgorithmEvidence.Known>(signature[0].procedure.algorithm).algorithm)
        assertEquals(setOf("RSA-PKCS1-1.5-SHA-384", "RSA-PKCS1-1.5-SHA-512"),
            assertIs<AlgorithmEvidence.Alternatives>(signature[1].procedure.algorithm).algorithms.map { it.name }.toSet())
        assertEquals(CanonicalAlgorithms.hmac("SHA-256"), assertIs<AlgorithmEvidence.Known>(signature[2].procedure.algorithm).algorithm)
        val spec = rows.single { it.owner.endsWith("/HMACParameterSpec") }
        val macLength = signature[2].correlation!!.effectiveParameters.single { it.parameter.role.name == "macOutputLength" }
        assertEquals(spec.id, macLength.sourceFindingId)
        assertEquals(ArgumentEvidence.Known(MetadataValue.Integer(256)), macLength.parameter.evidence)
        assertNull(assertIs<AlgorithmEvidence.Known>(signature[3].procedure.algorithm).algorithm.digest)
        assertEquals(CanonicalAlgorithms.hash("SHA-256"),
            assertIs<AlgorithmEvidence.Known>(rows.single { it.method == "newDigestMethod" }.procedure.algorithm).algorithm)
        val reference = rows.single { it.method == "newReference" }
        assertEquals(ArgumentEvidence.NotDisclosed, reference.occurrence.invocation.arguments.first().evidence)
        assertEquals(ArgumentEvidence.NotDisclosed, reference.occurrence.invocation.arguments.last().evidence)
        assertIs<AlgorithmEvidence.Unresolved>(reference.procedure.algorithm)
        for (transform in rows.filter { it.method in setOf("newTransform", "newCanonicalizationMethod") }) {
            assertIs<AlgorithmEvidence.Unresolved>(transform.procedure.algorithm)
            assertIs<ArgumentEvidence.Known>(transform.procedure.parameters.single().evidence)
        }
        assertTrue(CryptoFunction.SIGN in rows.single { it.method == "sign" }.procedure.functions)
        val validation = rows.filter { it.method == "validate" }
        assertTrue(validation.all { CryptoFunction.VERIFY in it.procedure.functions })
        assertIs<AlgorithmEvidence.Unresolved>(validation.single { it.owner.endsWith("/XMLSignature") }.procedure.algorithm)
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.hash("SHA-256")),
            validation.single { it.owner.endsWith("/Reference") }.procedure.algorithm)
        assertIs<AlgorithmEvidence.Unresolved>(rows.single { it.method == "unmarshalXMLSignature" }.procedure.algorithm)
        val unknown = rows("xmlJdkUnknown", "jdk-xml-dsig").filter { it.method != "getInstance" }
        assertIs<AlgorithmEvidence.Unresolved>(unknown[0].procedure.algorithm)
        assertEquals(ArgumentEvidence.NotDisclosed, unknown[1].occurrence.invocation.arguments.first().evidence)
        assertTrue(unknown[2].procedure.algorithm is AlgorithmEvidence.Partial || unknown[2].procedure.algorithm is AlgorithmEvidence.Unresolved)
    }

    @Test
    fun `JSR 105 signing and validation follow the signature and each reference configuration`() {
        val rows = rows("xmlJdkFlow", "jdk-xml-dsig")
        val byId = rows.associateBy { it.id }
        val sign = rows.single { it.method == "sign" }
        val local = rows.first { it.owner.endsWith("/XMLSignature") && it.method == "validate" }
        val expected = AlgorithmEvidence.Known(CanonicalAlgorithms.rsaPkcs1Signature("SHA-256"))
        for (operation in listOf(sign, local)) {
            assertEquals(expected, operation.procedure.algorithm)
            val source = assertIs<AlgorithmSource.Configuration>(operation.procedure.algorithmSource).sources.single()
            assertEquals("newSignatureMethod", byId.getValue(source.sourceFindingId).method)
            assertEquals(listOf("newSignedInfo", "newXMLSignature"), source.viaFindingIds.map { byId.getValue(it).method })
            val references = requireNotNull(operation.procedure.referenceDigests)
            assertEquals(listOf(0, 1, 2), references.map { it.index })
            assertEquals(listOf(false, true, null), references.map { it.precomputed })
            assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.hash("SHA-256")), references[0].algorithm)
            assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.hash("SHA-384")), references[1].algorithm)
            assertEquals(AlgorithmEvidence.Alternatives(setOf(CanonicalAlgorithms.hash("SHA-256"), CanonicalAlgorithms.hash("SHA-384"))),
                references[2].algorithm)
            for (reference in references) for (path in reference.sources) {
                assertEquals("newDigestMethod", byId.getValue(path.sourceFindingId).method)
                assertEquals(listOf("newReference", "newSignedInfo", "newXMLSignature"), path.viaFindingIds.map { byId.getValue(it).method })
            }
        }
        val signatureValue = rows.single { it.owner.endsWith("\$SignatureValue") && it.method == "validate" }
        assertEquals(expected, signatureValue.procedure.algorithm)
        assertNull(signatureValue.procedure.referenceDigests)
        val reference = rows.single { it.owner.endsWith("/Reference") && it.method == "validate" }
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.hash("SHA-384")), reference.procedure.algorithm)
        assertNull(reference.procedure.referenceDigests)
        val parsed = rows.last { it.owner.endsWith("/XMLSignature") && it.method == "validate" }
        assertIs<AlgorithmEvidence.Unresolved>(parsed.procedure.algorithm)
        assertNull(parsed.procedure.referenceDigests)
        val external = rows("xmlJdkFlowUnknown", "jdk-xml-dsig").single { it.method == "sign" }
        val escaped = rows("xmlJdkFlowEscaped", "jdk-xml-dsig").single { it.method == "sign" }
        for (unproven in listOf(external, escaped)) {
            assertEquals(AlgorithmEvidence.Partial(setOf(expected.algorithm), UnresolvedReason.UNCERTAIN_RECEIVER_STATE),
                unproven.procedure.algorithm)
            assertNull(unproven.procedure.referenceDigests)
        }
    }

    @Test
    fun `JSR 105 follows ordered references and configuration from bounded helper returns`() {
        val entry = MethodSignature("fixture/phase9/Phase9Fixture", "xmlJdkFlowViaHelper", "(Ljavax/xml/crypto/dsig/XMLSignContext;)V")
        val boundary = AnalysisBoundary(clientArtifacts = setOf(classes), trace = ImplementationTraceOptions(traceJdkBodies = false),
            interprocedural = InterproceduralOptions(enabled = true, entryPoints = setOf(entry)))
        val findings = ClasspathScanner().scan(CryptoLibraryIdentification.identify(input, boundary = boundary)).cryptoInventory.findings
        val uses = findings.filter { it.occurrence.invocation.caller == entry && it.method == "sign" }
        val baseline = uses.single { it.occurrence.invocation.context == null }
        assertIs<AlgorithmEvidence.Unresolved>(baseline.procedure.algorithm)
        val contextual = uses.single { it.occurrence.invocation.context != null }
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.rsaPkcs1Signature("SHA-256")), contextual.procedure.algorithm)
        val digest = requireNotNull(contextual.procedure.referenceDigests).single()
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.hash("SHA-256")), digest.algorithm)
        val source = findings.single { it.id == digest.sources.single().sourceFindingId }
        assertEquals("localXmlSignature", source.occurrence.invocation.caller.name)
        assertEquals(entry, source.occurrence.invocation.context?.root)
    }

    @Test
    fun `Nimbus JOSE preserves header algorithms and key management separately and never claims token runtime configuration`() {
        val rows = rows("nimbus", "nimbus-jose")
        val headers = rows.filter { it.owner == "com/nimbusds/jose/JWSHeader" }
        assertEquals(CanonicalAlgorithms.rsaPkcs1Signature("SHA-256"), assertIs<AlgorithmEvidence.Known>(headers[0].procedure.algorithm).algorithm)
        assertEquals(setOf(CanonicalAlgorithms.hmac("SHA-256"), CanonicalAlgorithms.hmac("SHA-512")), assertIs<AlgorithmEvidence.Alternatives>(headers[1].procedure.algorithm).algorithms)
        val encrypted = rows.single { it.owner.endsWith("/JWEHeader") }
        assertEquals(CanonicalAlgorithms.aesGcm(256), assertIs<AlgorithmEvidence.Known>(encrypted.procedure.algorithm).algorithm)
        assertEquals(ArgumentEvidence.Known(MetadataValue.Text("RSA-OAEP-256")), encrypted.procedure.parameters.single { it.role.name == "keyManagement" }.evidence)
        assertTrue(rows.any { it.method == "sign" && CryptoFunction.SIGN in it.procedure.functions })
        assertTrue(rows("nimbusUnknown", "nimbus-jose").all { it.procedure.algorithm is AlgorithmEvidence.Unresolved })
    }

    @Test
    fun `JJWT modern and legacy signatures converge with Nimbus and secret arguments are not disclosed`() {
        val rows = rows("jjwt", "jjwt")
        val signing = rows.filter { it.method == "signWith" }
        assertEquals(listOf(CanonicalAlgorithms.hmac("SHA-256"), CanonicalAlgorithms.hmac("SHA-512")), signing.map { assertIs<AlgorithmEvidence.Known>(it.procedure.algorithm).algorithm })
        assertEquals(ArgumentEvidence.NotDisclosed, signing[1].occurrence.invocation.arguments[1].evidence)
        val encryption = rows.single { it.method == "encryptWith" }
        assertEquals(CanonicalAlgorithms.aesGcm(128), assertIs<AlgorithmEvidence.Known>(encryption.procedure.algorithm).algorithm)
        assertEquals(ArgumentEvidence.Known(MetadataValue.Text("A128KW")), encryption.procedure.parameters.single { it.role.name == "keyManagement" }.evidence)
        assertIs<AlgorithmEvidence.Unresolved>(rows.single { it.method == "compact" }.procedure.algorithm)
        assertTrue(rows("jjwtUnknown", "jjwt").all { it.procedure.algorithm is AlgorithmEvidence.Unresolved })
    }

    @Test
    fun `export new evidence types as CycloneDX 1_7 and merge equivalent assets across rule packs`() {
        val inventory = scan.cryptoInventory
        val json = CycloneDxExporter().generate(CbomExportInput(application, inventory, scan.artifacts.map { it.provenance() }))
        assertTrue(JsonParser().validate(json, Version.VERSION_17).isEmpty())
        assertFalse(json.contains("PRIVATE_"))
        val mapper = ObjectMapper()
        val document = mapper.readTree(json)
        assertEquals("6", document.path("properties").single { it.path("name").asText() == CbomProperties.EVIDENCE_VERSION }.path("value").asText())
        assertTrue(json.contains("SYMBOL"))
        assertTrue(json.contains("TEXT_LIST"))
        val aes = inventory.assets.single { it.algorithm == CanonicalAlgorithms.aesGcm(128) }
        val contributors = aes.evidence.mapNotNull { item -> inventory.findings.find { it.id == item.findingId }?.rule?.pack?.id }.toSet()
        assertTrue(contributors.containsAll(setOf("tink", "santuario", "jjwt")), contributors.toString())
    }

    @Test
    fun `persistent cache retains approved symbolic references and complete inline list evidence`() {
        val store = PersistentAnalysisCache(temp.resolve("phase9-cache"))
        val scanner = ClasspathScanner(cache = store)
        val first = scanner.scan(plan)
        val second = scanner.scan(plan)
        assertTrue(second.cacheStatistics!!.byKind.getValue(CacheKind.CLIENT_ARTIFACT).hits > 0,
            "Cold: ${first.cacheStatistics}; hot: ${second.cacheStatistics}; diagnostics: ${first.diagnostics.groupingBy { it.code }.eachCount()}")
        assertEquals(first.cryptoInventory, second.cryptoInventory)
        assertEquals(scan.cryptoInventory, second.cryptoInventory)
    }

    private fun rows(caller: String, pack: String) = findings.filter { it.occurrence.invocation.caller.name == caller && it.rule.pack.id == pack }
        .sortedBy { it.occurrence.invocation.instructionIndex }
    private val CryptoFinding.method get() = occurrence.invocation.invoked.name
    private val CryptoFinding.owner get() = occurrence.invocation.invoked.owner

    private fun missingDeclarations(pack: CryptoRulePack): List<MethodSignature> {
        val signatures = pack.rules.map { it.declaration }.distinct()
        return signatures.groupBy { it.owner }.flatMap { (owner, expected) ->
            val resource = "$owner.class"
            val bytes = if (owner.startsWith("javax/")) ClassLoader.getSystemResourceAsStream(resource)?.use { it.readBytes() }
            else runtime.firstNotNullOfOrNull { path ->
                JarFile(path.toFile(), false, JarFile.OPEN_READ, Runtime.version()).use { jar ->
                    jar.getJarEntry(resource)?.let { jar.getInputStream(it).use { stream -> stream.readBytes() } }
                }
            }
            if (bytes == null) return@flatMap expected
            val found = mutableSetOf<MethodSignature>()
            ClassReader(bytes).accept(object : ClassVisitor(Opcodes.ASM9) {
                override fun visitMethod(access: Int, name: String, descriptor: String, signature: String?, exceptions: Array<out String>?): MethodVisitor? {
                    if (access and Opcodes.ACC_PUBLIC != 0) found += MethodSignature(owner, name, descriptor)
                    return null
                }
            }, ClassReader.SKIP_CODE or ClassReader.SKIP_DEBUG or ClassReader.SKIP_FRAMES)
            expected.filterNot { it in found }
        }
    }
}
