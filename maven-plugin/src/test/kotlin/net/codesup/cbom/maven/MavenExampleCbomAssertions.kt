package net.codesup.cbom.maven

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import net.codesup.cbom.export.CbomProperties
import org.cyclonedx.Version
import org.cyclonedx.parsers.JsonParser
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.*

/** Expectations for the public checked-in example, not incidental total finding counts. */
internal class MavenExampleCbomAssertions(private val file: Path, private val rsaBits: Int = 2048,
                                           private val sha3Bits: Int = 512) {
    private val mapper = ObjectMapper()
    private val json = Files.readString(file)
    private val bom = mapper.readTree(json)
    private val components = bom.path("components").toList()
    private val assets = components.filter { it.path("type").asText() == "cryptographic-asset" }
    private val findings = properties(bom, CbomProperties.FINDING)
    private val unclassified = properties(bom, CbomProperties.UNCLASSIFIED)

    fun verify() {
        val errors = JsonParser().validate(json, Version.VERSION_17)
        assertTrue(errors.isEmpty(), "Invalid example CycloneDX CBOM: $errors")
        val expected = setOf("SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-$sha3Bits", "AES", "AES-GCM",
            "RSA", "RSA-PKCS1-1.5-SHA-256", "HMAC", "TLS 1.2", "TLS 1.3", "ML-KEM-768",
            "ML-DSA-65", "SLH-DSA-SHA2-128s", "AES-128-GCM", "AES-256-GCM", "HMAC-SHA-256")
        assertTrue(assets.map { it.path("name").asText() }.containsAll(expected))
        assertEquals("6", bom.path("properties").single { it.path("name").asText() == CbomProperties.EVIDENCE_VERSION }
            .path("value").asText())
        verifyBuildProvenance()
        verifyJca()
        verifyBouncyCastle()
        verifyContextualDigests()
        verifyExternalConfiguration()
        verifyPhase9()
        verifyXmlSecurityExtensions()
        verifyPhase10()
    }

    private fun verifyBuildProvenance() {
        val application = bom.at("/metadata/component")
        assertEquals("pkg:maven/net.codesup.cbom.examples/maven-jca-bouncycastle@1.0.0-SNAPSHOT",
            application.path("purl").asText())
        val appArtifact = properties(application, CbomProperties.ARTIFACT).single()
        assertEquals("APPLICATION", appArtifact.path("role").asText())
        assertEquals("CLASS_DIRECTORY", appArtifact.path("kind").asText())
        assertEquals(file.parent.parent.resolve("classes").toRealPath(),
            Path.of(appArtifact.path("location").asText()).toRealPath())
        assertTrue(appArtifact.path("sha256").asText().matches(Regex("[0-9a-f]{64}")))

        val libraries = components.filterNot { it.path("type").asText() == "cryptographic-asset" }
        val expectedDirect = setOf("org.bouncycastle/bcprov-jdk18on@1.87",
            "com.google.crypto.tink/tink@1.24.0", "org.apache.santuario/xmlsec@4.0.4",
            "com.nimbusds/nimbus-jose-jwt@10.11", "io.jsonwebtoken/jjwt-api@0.13.0",
            "io.jsonwebtoken/jjwt-impl@0.13.0", "io.jsonwebtoken/jjwt-jackson@0.13.0",
            "org.glassfish.jaxb/jaxb-runtime@4.0.5")
            .map { "pkg:maven/$it" }.toSet()
        val byPurl = libraries.associateBy { it.path("purl").asText() }
        assertTrue(byPurl.keys.containsAll(expectedDirect), "Missing example dependencies: ${expectedDirect - byPurl.keys}")
        assertTrue(byPurl.keys.none { it.startsWith("pkg:maven/net.codesup.cbom/") || it.startsWith("pkg:maven/org.apache.maven/") })
        for (library in libraries) {
            val artifact = properties(library, CbomProperties.ARTIFACT).single()
            assertEquals("RUNTIME_DEPENDENCY", artifact.path("role").asText())
            assertEquals("JAR", artifact.path("kind").asText())
            assertTrue(artifact.path("sha256").asText().matches(Regex("[0-9a-f]{64}")))
        }
        fun dependenciesOf(component: JsonNode) = bom.path("dependencies").single {
            it.path("ref").asText() == component.path("bom-ref").asText()
        }.path("dependsOn").map { it.asText() }
        assertTrue(dependenciesOf(application).containsAll(expectedDirect.map { byPurl.getValue(it).path("bom-ref").asText() }))
        val jackson = libraries.single { it.path("purl").asText().startsWith("pkg:maven/com.fasterxml.jackson.core/jackson-databind@") }
        assertTrue(jackson.path("bom-ref").asText() in dependenciesOf(byPurl.getValue("pkg:maven/io.jsonwebtoken/jjwt-jackson@0.13.0")))

        val codec = libraries.single { it.path("purl").asText().startsWith("pkg:maven/commons-codec/commons-codec@") }
        val codecRef = codec.path("bom-ref").asText()
        assertTrue(codecRef in dependenciesOf(byPurl.getValue("pkg:maven/org.apache.santuario/xmlsec@4.0.4")))
        assertFalse(codecRef in dependenciesOf(application), "Commons Codec must remain a transitive dependency")
        verifyTransitiveDigest(codecRef)

        val occurrences = (findings + unclassified).map { it.path("occurrence") }
        val clientIds = occurrences.filter { it.path("origin").asText() == "CLIENT_REFERENCE" }
            .map { it.path("id").asText() }.toSet()
        for (group in setOf("org.bouncycastle", "com.google.crypto.tink", "org.apache.santuario",
            "com.nimbusds", "io.jsonwebtoken")) {
            val implementation = occurrences.filter { it.at("/artifact/component/group").asText() == group }
            assertTrue(implementation.isNotEmpty(), "Expected reached implementation for $group")
            for (occurrence in implementation) {
                assertEquals("REACHED_IMPLEMENTATION", occurrence.path("origin").asText())
                val roots = occurrence.path("clientEntryPointIds").map { it.asText() }
                assertTrue(roots.isNotEmpty() && clientIds.containsAll(roots), "Only reached paths may contribute")
            }
        }
        val diagnostics = properties(bom, CbomProperties.DIAGNOSTIC)
        assertTrue(diagnostics.any {
            it.path("code").asText() == "JDK_RELEASE_MISMATCH" && it.path("message").asText().contains("target release 21")
        })
        assertFalse(diagnostics.any { it.path("code").asText() == "CONTEXT_ANALYSIS_INCOMPLETE" },
            diagnostics.filter { it.path("code").asText() == "CONTEXT_ANALYSIS_INCOMPLETE" }.toString())
    }

    private fun verifyTransitiveDigest(codecRef: String) {
        val contextualDigestCalls = findings.filter {
            val inv = invocation(it)
            inv.at("/caller/owner").asText() == "org/apache/commons/codec/digest/DigestUtils" &&
                inv.at("/invoked/owner").asText() == MESSAGE_DIGEST &&
                inv.at("/context/root/name").asText() == "contextualDemo"
        }
        val factory = contextualDigestCalls.single {
            invocation(it).at("/caller/name").asText() == "getMessageDigest" &&
                invocation(it).at("/invoked/name").asText() == "getInstance"
        }
        val digest = contextualDigestCalls.single {
            invocation(it).at("/caller/name").asText() == "sha3_224" &&
                invocation(it).at("/invoked/name").asText() == "digest"
        }
        for (finding in listOf(factory, digest)) {
            known(finding, "SHA3-224")
            assertDeclaredContext(finding)
            assertEquals(codecRef, finding.at("/occurrence/artifactRef").asText())
            assertEquals("CLIENT_REFERENCE", finding.at("/occurrence/origin").asText())
        }
        assertEquals("SHA3-224", argument(factory).at("/evidence/value/value").asText())
    }

    private fun verifyJca() {
        val sha256 = call("JcaExamples", "sha256", MESSAGE_DIGEST, "getInstance")
        known(sha256, "SHA-256")
        assertEquals("jdk-jca-jce", sha256.at("/rule/packId").asText())
        assertEquals("JcaExamples.java", invocation(sha256).path("sourceFile").asText())
        assertTrue(invocation(sha256).path("sourceLine").asInt() > 0)
        known(call("JcaExamples", "sha256", MESSAGE_DIGEST, "digest"), "SHA-256")

        val aes = call("JcaExamples", "aesGcmRoundTrip", "javax/crypto/KeyGenerator", "init")
        known(aes, "AES")
        numericParameter(aes, "keySize", 256)
        numericParameter(call("JcaExamples", "aesGcmRoundTrip", "javax/crypto/spec/GCMParameterSpec", "<init>"),
            "tagSize", 128)
        val factories = calls("JcaExamples", "aesGcmRoundTrip", CIPHER, "getInstance")
        assertEquals(2, factories.size)
        factories.forEach {
            known(it, "AES-GCM")
            assertEquals("AES/GCM/NoPadding", argument(it).at("/evidence/value/value").asText())
        }
        val operations = calls("JcaExamples", "aesGcmRoundTrip", CIPHER, "doFinal")
        assertEquals(2, operations.size)
        operations.forEach { known(it, "AES-GCM") }
        val identities = operations.map { it.at("/correlation/receiver/candidates/0/identity") }
        assertTrue(identities.none { it.isMissingNode || it.isNull })
        assertEquals(2, identities.distinct().size, "Encryption and decryption must have separate cipher receivers")
        val modes = operations.associateBy { effectiveParameter(it, "operationMode").at("/evidence/value/value").asText() }
        assertEquals(setOf("encrypt", "decrypt"), modes.keys)
        assertEquals(128, effectiveParameter(modes.getValue("encrypt"), "tagSize").at("/evidence/value/value").asInt())

        val rsa = call("JcaExamples", "rsaSignAndVerify", KEY_PAIR_GENERATOR, "initialize")
        known(rsa, "RSA")
        numericParameter(rsa, "keySize", 3072)
        known(call("JcaExamples", "rsaSignAndVerify", KEY_PAIR_GENERATOR, "generateKeyPair"), "RSA")
        for ((method, function) in listOf("sign" to "SIGN", "verify" to "VERIFY")) {
            val signature = call("JcaExamples", "rsaSignAndVerify", "java/security/Signature", method)
            known(signature, "RSA-PKCS1-1.5-SHA-256")
            assertTrue(signature.path("functions").any { it.asText() == function })
        }
    }

    private fun verifyBouncyCastle() {
        val sha256 = call("BouncyCastleExamples", "sha256", BC_SHA256, "<init>")
        known(sha256, "SHA-256")
        assertEquals("bouncycastle-lightweight", sha256.at("/rule/packId").asText())
        known(call("BouncyCastleExamples", "sha256", BC_SHA256, "doFinal"), "SHA-256")
        // The JCA and lightweight BC APIs refer to the same canonical SHA-256 asset.
        assertEquals(call("JcaExamples", "sha256", MESSAGE_DIGEST, "getInstance").at("/algorithm/algorithmRefs"),
            sha256.at("/algorithm/algorithmRefs"))

        val sha3 = call("BouncyCastleExamples", "sha3_256", BC_SHA3, "<init>")
        known(sha3, "SHA3-256")
        numericParameter(sha3, "digestSize", 256)
        val finalDigest = call("BouncyCastleExamples", "sha3_256", BC_SHA3, "doFinal")
        // The unmodeled intervening receiver call (getDigestSize) weakens confidence.
        // Keep the candidate algorithm without asserting that receiver state is proven.
        candidate(finalDigest, "SHA3-256", "PARTIAL")
        assertEquals("UNCERTAIN_RECEIVER_STATE", finalDigest.at("/algorithm/reason").asText())

        val mac = call("BouncyCastleExamples", "hmacSha256", "org/bouncycastle/crypto/macs/HMac", "doFinal")
        known(mac, "HMAC")
        assertTrue(mac.path("functions").any { it.asText() == "MAC" })
    }

    private fun verifyContextualDigests() {
        val baseline = call("JcaExamples", "createDigest", MESSAGE_DIGEST, "getInstance")
        assertEquals("UNKNOWN", argument(baseline).at("/evidence/status").asText())
        assertEquals("UNRESOLVED", baseline.at("/algorithm/status").asText())

        val contexts = calls("JcaExamples", "createDigest", MESSAGE_DIGEST, "getInstance", baseline = false)
        assertEquals(2, contexts.size)
        val byAlgorithm = contexts.associateBy { argument(it).at("/evidence/value/value").asText() }
        assertEquals(setOf("SHA-384", "SHA-512"), byAlgorithm.keys)
        assertEquals(2, contexts.map { it.at("/occurrence/id").asText() }.distinct().size)
        for ((algorithm, finding) in byAlgorithm) {
            known(finding, algorithm)
            assertEquals(baseline.at("/occurrence/physicalId"), finding.at("/occurrence/physicalId"))
            assertDeclaredContext(finding)
            val origins = argument(finding).path("origins")
            assertTrue(origins.any { it.path("kind").asText() == "PASSED_ARGUMENT" && it.at("/target/name").asText() == "createDigest" })
            assertTrue(origins.any { it.path("kind").asText() == "CALLER_PARAMETER" && it.at("/name/name").asText() == "algorithm" })
        }
        val unknown = call("JcaExamples", "runtimeSelectedDigest", MESSAGE_DIGEST, "getInstance")
        assertEquals("UNKNOWN", argument(unknown).at("/evidence/status").asText())
        assertEquals("UNRESOLVED", unknown.at("/algorithm/status").asText())
    }

    private fun verifyExternalConfiguration() {
        fun configuredParameter(method: String, owner: String, invoked: String, role: String, bits: Int,
                                localName: String, computation: String, key: String, source: String, algorithm: String) {
            val found = calls("ExternalConfigurationExamples", method, owner, invoked, baseline = null)
            assertTrue(found.any { invocation(it).path("context").isNull })
            assertTrue(found.any { !invocation(it).path("context").isNull })
            for (finding in found) {
                if (owner == BC_SHA3) {
                    candidate(finding, algorithm, "PARTIAL")
                    assertEquals("CONFIGURATION_OVERRIDE_POSSIBLE", finding.at("/algorithm/reason").asText())
                } else known(finding, algorithm)

                val parameter = finding.path("parameters").single { it.path("role").asText() == role }
                assertEquals("BITS", parameter.path("unit").asText())
                conditional(parameter.path("evidence"), bits)
                conditional(argument(finding).path("evidence"), bits)
                val origins = argument(finding).path("origins")
                assertTrue(origins.any { it.path("kind").asText() == "LOCAL_VARIABLE" && it.path("name").asText() == localName })
                assertTrue(origins.any { it.path("kind").asText() == "COMPUTATION" && it.path("operation").asText() == computation })
                val origin = origins.single { it.path("kind").asText() == "CONFIGURATION_READ" }
                assertEquals(key, origin.path("key").asText())
                assertEquals(source, origin.path("source").asText())
                assertTrue(origin.path("runtimeOverridePossible").asBoolean())
                if (source == "CLASSPATH_PROPERTIES") {
                    assertEquals("crypto-example.properties", origin.at("/resource/resourceEntry").asText())
                    assertEquals("APPLICATION", origin.at("/resource/role").asText())
                    assertEquals(file.parent.parent.resolve("classes").toRealPath(),
                        Path.of(origin.at("/resource/location").asText()).toRealPath())
                } else assertTrue(origin.path("resource").isNull)
            }
        }
        configuredParameter("rsaFromPropertiesFile", KEY_PAIR_GENERATOR, "initialize", "keySize", rsaBits,
            "keyBits", "java/util/Properties.getProperty", "rsa.key.bits", "CLASSPATH_PROPERTIES", "RSA")
        configuredParameter("sha3FromSystemProperty", BC_SHA3, "<init>", "digestSize", sha3Bits,
            "digestBits", "java/lang/System.getProperty", "cbom.example.sha3.bits", "PROVIDED_SYSTEM_PROPERTY", "SHA3-$sha3Bits")
        for (generation in calls("ExternalConfigurationExamples", "rsaFromPropertiesFile", KEY_PAIR_GENERATOR,
            "generateKeyPair", baseline = null)) {
            known(generation, "RSA")
            conditional(effectiveParameter(generation, "keySize").path("evidence"), rsaBits)
        }
        for (digest in calls("ExternalConfigurationExamples", "sha3FromSystemProperty", BC_SHA3, "doFinal", baseline = null)) {
            candidate(digest, "SHA3-$sha3Bits", "PARTIAL")
        }
    }

    private fun conditional(evidence: JsonNode, bits: Int) {
        assertEquals("CONDITIONAL", evidence.path("status").asText())
        assertTrue(evidence.path("runtimeOverridePossible").asBoolean())
        assertEquals(1, evidence.path("values").size())
        assertEquals("INTEGER", evidence.path("values").first().path("type").asText())
        assertEquals(bits, evidence.path("values").first().path("value").asInt())
    }

    private fun verifyPhase9() {
        fun phase9(className: String, method: String, owner: String, invoked: String, pack: String): JsonNode =
            call(className, method, owner, invoked).also {
                assertEquals(pack, it.at("/rule/packId").asText())
                assertEquals("CLIENT_REFERENCE", it.at("/occurrence/origin").asText())
                assertTrue(invocation(it).path("sourceLine").asInt() > 0)
            }
        fun textList(finding: JsonNode, role: String, values: List<String>) {
            val evidence = parameter(finding, role).path("evidence")
            assertEquals("KNOWN", evidence.path("status").asText())
            assertEquals("TEXT_LIST", evidence.at("/value/type").asText())
            assertEquals(values, evidence.at("/value/values").map { it.asText() })
        }
        fun symbol(finding: JsonNode, index: Int, field: String) {
            val arg = invocation(finding).path("arguments")[index]
            assertEquals("KNOWN", arg.at("/evidence/status").asText())
            assertEquals("SYMBOL", arg.at("/evidence/value/type").asText())
            assertEquals(field, arg.at("/evidence/value/field/name").asText())
        }
        val engine = "javax/net/ssl/SSLEngine"
        val protocols = phase9("JsseExamples", "configureTls", engine, "setEnabledProtocols", "jsse")
        algorithms(protocols, setOf("TLS 1.2", "TLS 1.3"), "ALTERNATIVES")
        textList(protocols, "protocol", listOf("TLSv1.3", "TLSv1.2"))
        val suites = listOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384")
        textList(phase9("JsseExamples", "configureTls", engine, "setEnabledCipherSuites", "jsse"), "cipherSuites", suites)
        val handshake = phase9("JsseExamples", "configureTls", engine, "beginHandshake", "jsse")
        assertEquals("UNRESOLVED", handshake.at("/algorithm/status").asText(), "No negotiated session is observed")
        assertEquals(suites, effectiveParameter(handshake, "cipherSuites").at("/evidence/value/values").map { it.asText() })
        assertEquals(listOf("TLSv1.3", "TLSv1.2"), effectiveParameter(handshake, "protocol").at("/evidence/value/values").map { it.asText() })
        assertEquals(1, effectiveParameter(handshake, "clientMode").at("/evidence/value/value").asInt())
        for ((method, role, values) in listOf(
            Triple("setNamedGroups", "namedGroups", listOf("x25519", "secp256r1")),
            Triple("setSignatureSchemes", "signatureSchemes", listOf("ed25519", "rsa_pss_rsae_sha256")))) {
            textList(phase9("JsseExamples", "additionalTlsParameters", "javax/net/ssl/SSLParameters", method, "jsse"), role, values)
        }

        for ((method, family, field, algorithm) in listOf(
            listOf("mlKemRoundTrip", "MLKEM", "ml_kem_768", "ML-KEM-768"),
            listOf("mlDsaSignAndVerify", "MLDSA", "ml_dsa_65", "ML-DSA-65"),
            listOf("slhDsaSignAndVerify", "SLHDSA", "sha2_128s", "SLH-DSA-SHA2-128s"))) {
            val config = phase9("PqcExamples", method, "org/bouncycastle/crypto/params/${family}KeyGenerationParameters", "<init>", "bouncycastle-pqc")
            known(config, algorithm)
            symbol(config, 1, field)
            val gen = phase9("PqcExamples", method, "org/bouncycastle/crypto/generators/${family}KeyPairGenerator", "generateKeyPair", "bouncycastle-pqc")
            function(gen, "GENERATE_KEY_PAIR")
            assertEquals(algorithm, effectiveParameter(gen, "parameterSet").at("/evidence/value/value").asText())
        }
        val kem = "org/bouncycastle/crypto/kems/MLKEM"
        function(phase9("PqcExamples", "mlKemRoundTrip", "${kem}Generator", "generateEncapsulated", "bouncycastle-pqc"), "ENCAPSULATE")
        function(phase9("PqcExamples", "mlKemRoundTrip", "${kem}Extractor", "extractSecret", "bouncycastle-pqc"), "DECAPSULATE")
        for ((method, owner, family) in listOf(
            Triple("mlDsaSignAndVerify", "org/bouncycastle/crypto/signers/MLDSASigner", "ML-DSA"),
            Triple("slhDsaSignAndVerify", "org/bouncycastle/crypto/signers/SLHDSASigner", "SLH-DSA"))) {
            for ((operation, kind) in listOf("generateSignature" to "SIGN", "verifySignature" to "VERIFY")) {
                val finding = phase9("PqcExamples", method, owner, operation, "bouncycastle-pqc")
                known(finding, family)
                function(finding, kind)
            }
        }
        val jcaKem = call("PqcExamples", "jcaMlKemKeyGeneration", KEY_PAIR_GENERATOR, "initialize")
        symbol(jcaKem, 0, "ml_kem_512")
        assertEquals("ML-KEM-512", parameter(jcaKem, "parameterSet").at("/evidence/value/value").asText())

        val tinkTyped = phase9("TinkExamples", "typedAeadRoundTrip", "com/google/crypto/tink/KeysetHandle", "generateNew", "tink")
        known(tinkTyped, "AES-128-GCM")
        symbol(tinkTyped, 0, "AES128_GCM")
        val tinkNamed = phase9("TinkExamples", "namedAeadRoundTrip", "com/google/crypto/tink/KeyTemplates", "get", "tink")
        known(tinkNamed, "AES-256-GCM")
        assertEquals("AES256_GCM", argument(tinkNamed).at("/evidence/value/value").asText())
        for (method in listOf("typedAeadRoundTrip", "namedAeadRoundTrip")) {
            for (op in listOf("encrypt", "decrypt")) {
                val finding = phase9("TinkExamples", method, "com/google/crypto/tink/Aead", op, "tink")
                function(finding, "CIPHER_PROCESS")
                assertEquals(op, parameter(finding, "operationMode").at("/evidence/value/value").asText())
                assertEquals("UNRESOLVED", finding.at("/algorithm/status").asText())
            }
        }

        val xmlSignature = "org/apache/xml/security/signature/XMLSignature"
        val xmlSign = phase9("SantuarioExamples", "signAndVerify", xmlSignature, "<init>", "santuario")
        known(xmlSign, "RSA-PKCS1-1.5-SHA-256")
        assertEquals("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", parameter(xmlSign, "algorithm").at("/evidence/value/value").asText())
        known(phase9("SantuarioExamples", "signAndVerify", xmlSignature, "addDocument", "santuario"), "SHA-256")
        for ((op, kind) in listOf("sign" to "SIGN", "checkSignatureValue" to "VERIFY")) {
            val finding = phase9("SantuarioExamples", "signAndVerify", xmlSignature, op, "santuario")
            candidate(finding, "RSA-PKCS1-1.5-SHA-256", "PARTIAL")
            function(finding, kind)
        }
        val xmlOperations = calls("SantuarioExamples", "encryptionRoundTrip", "org/apache/xml/security/encryption/XMLCipher", "doFinal")
        assertEquals(2, xmlOperations.size)
        val xmlEncrypt = xmlOperations.single { it.at("/algorithm/status").asText() == "KNOWN" }
        known(xmlEncrypt, "AES-128-GCM")
        assertEquals("encrypt", effectiveParameter(xmlEncrypt, "operationMode").at("/evidence/value/value").asText())
        val xmlDecrypt = xmlOperations.single { it != xmlEncrypt }
        assertEquals("UNRESOLVED", xmlDecrypt.at("/algorithm/status").asText())
        assertEquals("decrypt", effectiveParameter(xmlDecrypt, "operationMode").at("/evidence/value/value").asText())

        val nimbusSign = phase9("JoseExamples", "nimbusSignature", "com/nimbusds/jose/JWSHeader", "<init>", "nimbus-jose")
        known(nimbusSign, "HMAC-SHA-256")
        symbol(nimbusSign, 0, "HS256")
        val nimbusEncrypt = phase9("JoseExamples", "nimbusEncryption", "com/nimbusds/jose/JWEHeader", "<init>", "nimbus-jose")
        val jjwtSign = phase9("JoseExamples", "jjwtSignature", "io/jsonwebtoken/JwtBuilder", "signWith", "jjwt")
        known(jjwtSign, "HMAC-SHA-256")
        symbol(jjwtSign, 1, "HS256")
        assertEquals(nimbusSign.at("/algorithm/algorithmRefs"), jjwtSign.at("/algorithm/algorithmRefs"))
        val jjwtEncrypt = phase9("JoseExamples", "jjwtEncryption", "io/jsonwebtoken/JwtBuilder", "encryptWith", "jjwt")
        symbol(nimbusEncrypt, 1, "A128GCM")
        symbol(jjwtEncrypt, 2, "A128GCM")
        for (finding in listOf(nimbusEncrypt, jjwtEncrypt)) {
            known(finding, "AES-128-GCM")
            assertEquals("dir", parameter(finding, "keyManagement").at("/evidence/value/value").asText())
            assertEquals(tinkTyped.at("/algorithm/algorithmRefs"), finding.at("/algorithm/algorithmRefs"))
            assertEquals(xmlEncrypt.at("/algorithm/algorithmRefs"), finding.at("/algorithm/algorithmRefs"))
        }
        function(phase9("JoseExamples", "nimbusSignature", "com/nimbusds/jose/JWSObject", "sign", "nimbus-jose"), "SIGN")
        function(phase9("JoseExamples", "nimbusSignature", "com/nimbusds/jose/JWSObject", "verify", "nimbus-jose"), "VERIFY")
        function(phase9("JoseExamples", "nimbusEncryption", "com/nimbusds/jose/JWEObject", "encrypt", "nimbus-jose"), "CIPHER_PROCESS")
        function(phase9("JoseExamples", "nimbusEncryption", "com/nimbusds/jose/JWEObject", "decrypt", "nimbus-jose"), "CIPHER_PROCESS")
        function(phase9("JoseExamples", "jjwtSignature", "io/jsonwebtoken/JwtParser", "parseSignedClaims", "jjwt"), "VERIFY")
        function(phase9("JoseExamples", "jjwtEncryption", "io/jsonwebtoken/JwtParser", "parseEncryptedContent", "jjwt"), "CIPHER_PROCESS")
    }

    private fun verifyXmlSecurityExtensions() {
        val stax = "StaxXmlSecurityExamples"
        val root = "org/apache/xml/security/stax/ext/"
        fun streaming(method: String, owner: String, invoked: String): JsonNode =
            call(stax, method, root + owner, invoked).also {
                assertEquals("santuario-stax", it.at("/rule/packId").asText())
                assertEquals("CLIENT_REFERENCE", it.at("/occurrence/origin").asText())
            }
        fun config(method: String, name: String, algorithm: String): JsonNode =
            streaming(method, "XMLSecurityProperties", name).also { known(it, algorithm) }
        val sign = "signAndVerify"
        val encrypt = "encryptionRoundTrip"
        val signAlgorithm = config(sign, "setSignatureAlgorithm", "RSA-PKCS1-1.5-SHA-256")
        val digest = config(sign, "setSignatureDigestAlgorithm", "SHA-256")
        val c14n = streaming(sign, "XMLSecurityProperties", "setSignatureCanonicalizationAlgorithm")
        assertEquals("http://www.w3.org/2001/10/xml-exc-c14n#", parameter(c14n, "canonicalizationMethod").at("/evidence/value/value").asText())
        val part = streaming(sign, "SecurePart", "<init>")
        known(part, "SHA-384")
        val transforms = streaming(sign, "SecurePart", "setTransforms")
        assertEquals(listOf("http://www.w3.org/2001/10/xml-exc-c14n#"), parameter(transforms, "xmlTransforms").at("/evidence/value/values").map { it.asText() })
        val addPart = streaming(sign, "XMLSecurityProperties", "addSignaturePart")
        val partState = addPart.at("/correlation/arguments").single { it.path("index").asInt() == 0 }.at("/objects/candidates").single()
        assertEquals(part.path("id"), partState.at("/creation/calls/0/findingId"))
        assertEquals(transforms.path("id"), partState.at("/definiteParameters/0/sourceFindingId"))
        val content = config(encrypt, "setEncryptionSymAlgorithm", "AES-128-GCM")
        val transport = config(encrypt, "setEncryptionKeyTransportAlgorithm", "RSA-OAEP")
        val transportDigest = config(encrypt, "setEncryptionKeyTransportDigestAlgorithm", "SHA-256")
        val mgf = streaming(encrypt, "XMLSecurityProperties", "setEncryptionKeyTransportMGFAlgorithm")
        assertEquals("MGF1-SHA-256", parameter(mgf, "maskGenerationAlgorithm").at("/evidence/value/value").asText())
        assertEquals("UNRESOLVED", mgf.at("/algorithm/status").asText())
        for ((method, action, settings) in listOf(
            Triple(sign, "SIGNATURE", listOf(signAlgorithm, digest, c14n)),
            Triple(encrypt, "ENCRYPTION", listOf(content, transport, transportDigest, mgf)))) {
            val actionFinding = streaming(method, "XMLSecurityProperties", "addAction")
            assertEquals(action, argument(actionFinding).at("/evidence/value/field/name").asText())
            assertEquals(action, parameter(actionFinding, "securityAction").at("/evidence/value/value").asText())
            val outboundFactory = streaming(method, "XMLSec", "getOutboundXMLSec")
            val state = outboundFactory.at("/correlation/arguments").single { it.path("index").asInt() == 0 }
                .at("/objects/candidates").single()
            assertFalse(state.path("invalidated").asBoolean())
            val evidenceIds = state.path("definiteParameters").map { it.path("sourceFindingId").asText() }.toSet()
            assertTrue(evidenceIds.containsAll(settings.map { it.path("id").asText() }))
            val outbound = streaming(method, "OutboundXMLSec", "processOutMessage")
            assertEquals(outboundFactory.path("id"), outbound.at("/correlation/receiver/candidates/0/creation/calls/0/findingId"))
            if (method == sign) {
                known(outbound, "RSA-PKCS1-1.5-SHA-256")
                assertEquals("CONFIGURATION", outbound.at("/algorithmSource/kind").asText())
                val reference = outbound.path("referenceDigests").single()
                assertEquals("KNOWN", reference.at("/algorithm/status").asText())
                assertEquals(part.path("id"), reference.at("/sources/0/sourceFindingId"))
                assertEquals(listOf(addPart.path("id"), outboundFactory.path("id")), reference.at("/sources/0/viaFindingIds").toList())
            } else {
                assertEquals("UNRESOLVED", outbound.at("/algorithm/status").asText())
                assertTrue(outbound.path("referenceDigests").isMissingNode)
            }
            assertTrue(outbound.path("functions").isEmpty)
            val inbound = streaming(method, "InboundXMLSec", "processInMessage")
            assertEquals("UNRESOLVED", inbound.at("/algorithm/status").asText())
            assertTrue(inbound.path("functions").isEmpty)
            assertEquals("inbound", parameter(inbound, "securityDirection").at("/evidence/value/value").asText())
        }
        val jdk = "JdkXmlSignatureExamples"
        val dsig = "javax/xml/crypto/dsig/"
        fun standard(owner: String, invoked: String) = call(jdk, sign, dsig + owner, invoked).also {
            assertEquals("jdk-xml-dsig", it.at("/rule/packId").asText())
            assertEquals("CLIENT_REFERENCE", it.at("/occurrence/origin").asText())
        }
        val jdkSignature = standard("XMLSignatureFactory", "newSignatureMethod")
        known(jdkSignature, "RSA-PKCS1-1.5-SHA-256")
        assertEquals(signAlgorithm.at("/algorithm/algorithmRefs"), jdkSignature.at("/algorithm/algorithmRefs"))
        assertEquals(call("SantuarioExamples", sign, "org/apache/xml/security/signature/XMLSignature", "<init>").at("/algorithm/algorithmRefs"),
            jdkSignature.at("/algorithm/algorithmRefs"))
        val digestFactories = calls(jdk, sign, dsig + "XMLSignatureFactory", "newDigestMethod")
        val jdkDigest = digestFactories.single { it.at("/algorithm/algorithmRefs") == digest.at("/algorithm/algorithmRefs") }
        val payloadDigest = digestFactories.single { it != jdkDigest }
        known(jdkDigest, "SHA-256")
        known(payloadDigest, "SHA-384")
        assertEquals("DOM", parameter(standard("XMLSignatureFactory", "getInstance"), "xmlMechanism").at("/evidence/value/value").asText())
        assertEquals("http://www.w3.org/2000/09/xmldsig#enveloped-signature",
            parameter(standard("XMLSignatureFactory", "newTransform"), "xmlTransform").at("/evidence/value/value").asText())
        val jdkC14n = standard("XMLSignatureFactory", "newCanonicalizationMethod")
        assertEquals("UNRESOLVED", jdkC14n.at("/algorithm/status").asText())
        assertEquals("http://www.w3.org/TR/2001/REC-xml-c14n-20010315", parameter(jdkC14n, "canonicalizationMethod").at("/evidence/value/value").asText())
        val references = calls(jdk, sign, dsig + "XMLSignatureFactory", "newReference")
            .sortedBy { invocation(it).path("instructionIndex").asInt() }
        assertEquals(2, references.size)
        assertTrue(references.all { it.at("/algorithm/status").asText() == "UNRESOLVED" })
        for (factory in listOf("newSignedInfo", "newXMLSignature", "unmarshalXMLSignature"))
            assertEquals("UNRESOLVED", standard("XMLSignatureFactory", factory).at("/algorithm/status").asText())
        val info = standard("XMLSignatureFactory", "newSignedInfo")
        val xmlSignature = standard("XMLSignatureFactory", "newXMLSignature")
        val signOperation = standard("XMLSignature", "sign")
        function(signOperation, "SIGN")
        val validations = calls(jdk, sign, dsig + "XMLSignature", "validate")
        assertEquals(2, validations.size)
        val local = validations.single { it.at("/algorithm/status").asText() == "KNOWN" }
        val parsed = validations.single { it != local }
        for (validation in validations) function(validation, "VERIFY")
        assertEquals("UNRESOLVED", parsed.at("/algorithm/status").asText())
        assertTrue(parsed.path("referenceDigests").isNull || parsed.path("referenceDigests").isMissingNode)
        for (operation in listOf(signOperation, local)) {
            known(operation, "RSA-PKCS1-1.5-SHA-256")
            val algorithmSource = operation.path("algorithmSource")
            assertEquals("CONFIGURATION", algorithmSource.path("kind").asText())
            val signaturePath = algorithmSource.path("sources").single()
            assertEquals(jdkSignature.path("id"), signaturePath.path("sourceFindingId"))
            assertEquals(listOf(info.path("id"), xmlSignature.path("id")), signaturePath.path("viaFindingIds").toList())
            val digests = operation.path("referenceDigests")
            assertEquals(listOf(0, 1), digests.map { it.path("index").asInt() })
            for ((index, configuration) in listOf(jdkDigest, payloadDigest).withIndex()) {
                val referenceDigest = digests[index]
                assertEquals(configuration.path("algorithm"), referenceDigest.path("algorithm"))
                assertFalse(referenceDigest.path("precomputed").asBoolean(true))
                val path = referenceDigest.path("sources").single()
                assertEquals(configuration.path("id"), path.path("sourceFindingId"))
                assertEquals(listOf(references[index].path("id"), info.path("id"), xmlSignature.path("id")),
                    path.path("viaFindingIds").toList())
            }
        }
        assertFalse(json.contains("#example-payload"))
    }

    private fun verifyPhase10() {
        val example = "InterproceduralExamples"
        fun contextual(method: String, owner: String, invoked: String): JsonNode =
            calls(example, method, owner, invoked, baseline = false).single().also { assertDeclaredContext(it) }
        fun factory(method: String): JsonNode = contextual(method, MESSAGE_DIGEST, "getInstance").also {
            val baseline = call(example, method, MESSAGE_DIGEST, "getInstance")
            assertEquals("UNRESOLVED", baseline.at("/algorithm/status").asText())
            assertEquals(baseline.at("/occurrence/physicalId"), it.at("/occurrence/physicalId"))
            assertNotEquals(baseline.at("/occurrence/id"), it.at("/occurrence/id"))
        }
        fun dispatches(finding: JsonNode) = argument(finding).path("origins")
            .filter { it.path("kind").asText() == "RETURNED_VALUE" }.flatMap { it.at("/targetContext/dispatches") }
        val allocated = factory("allocatedDigest")
        known(allocated, "SHA-256")
        known(contextual("allocatedDigest", MESSAGE_DIGEST, "digest"), "SHA-256")
        val dispatch = dispatches(allocated).single()
        assertEquals("INTERFACE", dispatch.path("kind").asText())
        assertTrue(dispatch.at("/selected/owner").asText().endsWith("\$Sha256"))
        assertFalse(dispatch.path("hasUnknownAlternative").asBoolean())
        val allocation = dispatch.path("allocations").single()
        assertEquals("allocatedStrategy", allocation.at("/site/caller/name").asText())
        assertEquals("APPLICATION", allocation.at("/location/role").asText())
        assertTrue(allocation.at("/location/sha256").asText().matches(Regex("[0-9a-f]{64}")))

        val alternative = factory("alternativeDigest")
        val names = setOf("SHA-256", "SHA-384")
        algorithms(alternative, names, "ALTERNATIVES")
        algorithms(contextual("alternativeDigest", MESSAGE_DIGEST, "digest"), names, "ALTERNATIVES")
        assertEquals(names, argument(alternative).at("/evidence/values").map { it.path("value").asText() }.toSet())
        assertEquals(2, dispatches(alternative).size)
        assertTrue(dispatches(alternative).all { it.path("candidateTargets").size() == 2 && !it.path("hasUnknownAlternative").asBoolean() })
        val partial = factory("partialDigest")
        candidate(partial, "SHA-256", "PARTIAL")
        assertEquals("UNCERTAIN_DISPATCH", partial.at("/algorithm/reason").asText())
        assertEquals("PARTIAL", argument(partial).at("/evidence/status").asText())
        assertTrue(dispatches(partial).single().path("hasUnknownAlternative").asBoolean())
        candidate(contextual("partialDigest", MESSAGE_DIGEST, "digest"), "SHA-256", "PARTIAL")

        val recursive = factory("recursiveFactory")
        known(recursive, "SHA-512")
        assertEquals(2, invocation(recursive).at("/context/callSites").count { it.at("/caller/name").asText() == "recursiveFactory" })
        known(contextual("recursiveDigest", MESSAGE_DIGEST, "digest"), "SHA-512")

        val generator = "javax/crypto/KeyGenerator"
        for ((method, bits) in listOf("configuredKey" to 192, "recursiveConfiguredKey" to 256)) {
            val operation = contextual(method, generator, "generateKey")
            known(operation, "AES")
            val effective = operation.at("/correlation/effectiveParameters").single { it.at("/parameter/role").asText() == "keySize" }
            assertEquals("KNOWN", effective.at("/parameter/evidence/status").asText())
            assertEquals(bits, effective.at("/parameter/evidence/value/value").asInt())
            val source = findings.single { it.path("id").asText() == effective.path("sourceFindingId").asText() }
            numericParameter(source, "keySize", bits)
            assertDeclaredContext(source)
            if (method == "configuredKey") {
                val call = invocation(source).at("/context/dispatches").single()
                assertTrue(call.at("/selected/owner").asText().endsWith("\$RequestedConfiguration"))
                assertEquals("configuredKey", call.at("/allocations/0/site/caller/name").asText())
            } else {
                assertEquals("configureRecursively", invocation(source).at("/caller/name").asText())
                assertEquals(2, invocation(source).at("/context/callSites").count { it.at("/caller/name").asText() == "configureRecursively" })
            }
        }
        val joined = contextual("alternativeConfiguredKey", generator, "generateKey")
        known(joined, "AES")
        assertFalse(joined.at("/correlation/effectiveParameters").any { it.at("/parameter/role").asText() == "keySize" })
        val config = joined.at("/correlation/receiver/candidates/0/configuration").single()
        assertFalse(config.path("mayBeAbsent").asBoolean())
        assertFalse(config.path("truncated").asBoolean())
        val sources = config.path("calls").map { call -> findings.single { it.path("id").asText() == call.path("findingId").asText() } }
        assertEquals(2, sources.size)
        assertEquals(setOf(192, 256), sources.map { parameter(it, "keySize").at("/evidence/value/value").asInt() }.toSet())
        assertTrue(sources.all { it.at("/algorithm/status").asText() == "PARTIAL" && it.at("/algorithm/reason").asText() == "UNCERTAIN_DISPATCH" })
    }

    private fun assertDeclaredContext(finding: JsonNode) {
        assertEquals("contextualDemo", invocation(finding).at("/context/root/name").asText())
        assertEquals("DECLARED_ENTRYPOINT", invocation(finding).at("/context/rootKind").asText())
    }

    private fun parameter(finding: JsonNode, role: String): JsonNode =
        finding.path("parameters").single { it.path("role").asText() == role }

    private fun function(finding: JsonNode, function: String) {
        assertTrue(finding.path("functions").any { it.asText() == function })
    }

    private fun properties(node: JsonNode, name: String) = node.path("properties")
        .filter { it.path("name").asText() == name }.map { mapper.readTree(it.path("value").asText()) }

    private fun calls(className: String, method: String, owner: String, invoked: String, baseline: Boolean? = true) = findings.filter {
        val inv = invocation(it)
        inv.at("/caller/owner").asText() == "$EXAMPLE/$className" && inv.at("/caller/name").asText() == method &&
            inv.at("/invoked/owner").asText() == owner && inv.at("/invoked/name").asText() == invoked &&
            (baseline == null || inv.path("context").isNull == baseline)
    }

    private fun call(className: String, method: String, owner: String, invoked: String): JsonNode {
        val matching = calls(className, method, owner, invoked)
        assertEquals(1, matching.size, "Expected one baseline $className.$method -> $owner.$invoked")
        return matching.single()
    }

    private fun invocation(finding: JsonNode): JsonNode = finding.at("/occurrence/invocation")
    private fun argument(finding: JsonNode): JsonNode = invocation(finding).path("arguments").first()
    private fun effectiveParameter(finding: JsonNode, role: String): JsonNode =
        finding.at("/correlation/effectiveParameters").single { it.at("/parameter/role").asText() == role }.path("parameter")

    private fun known(finding: JsonNode, algorithm: String) = candidate(finding, algorithm, "KNOWN")

    private fun candidate(finding: JsonNode, algorithm: String, certainty: String) =
        algorithms(finding, setOf(algorithm), certainty)

    private fun algorithms(finding: JsonNode, algorithms: Set<String>, certainty: String) {
        assertEquals(certainty, finding.at("/algorithm/status").asText(), finding.at("/occurrence/invocation/caller").toString())
        val refs = finding.at("/algorithm/algorithmRefs").map { it.asText() }
        assertEquals(algorithms.size, refs.size)
        assertEquals(algorithms, refs.map { ref -> assets.single { it.path("bom-ref").asText() == ref }.path("name").asText() }.toSet())
        val assetCertainty = if (certainty == "ALTERNATIVES") "ALTERNATIVE" else certainty
        for (ref in refs) assertTrue(finding.path("candidateAssets").any {
            it.path("bomRef").asText() == ref && it.path("certainty").asText() == assetCertainty
        })
    }

    private fun numericParameter(finding: JsonNode, role: String, value: Int) {
        val parameter = finding.path("parameters").single { it.path("role").asText() == role }
        assertEquals("BITS", parameter.path("unit").asText())
        assertEquals("KNOWN", parameter.at("/evidence/status").asText())
        assertEquals("INTEGER", parameter.at("/evidence/value/type").asText())
        assertEquals(value, parameter.at("/evidence/value/value").asInt())
    }

    private companion object {
        const val EXAMPLE = "net/codesup/cbom/examples"
        const val MESSAGE_DIGEST = "java/security/MessageDigest"
        const val KEY_PAIR_GENERATOR = "java/security/KeyPairGenerator"
        const val CIPHER = "javax/crypto/Cipher"
        const val BC_SHA256 = "org/bouncycastle/crypto/digests/SHA256Digest"
        const val BC_SHA3 = "org/bouncycastle/crypto/digests/SHA3Digest"
    }
}
