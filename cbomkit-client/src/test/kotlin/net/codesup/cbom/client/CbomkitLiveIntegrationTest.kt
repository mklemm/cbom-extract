package net.codesup.cbom.client

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import net.codesup.cbom.analysis.Classpath
import net.codesup.cbom.analysis.ClasspathEntry
import net.codesup.cbom.analysis.ClasspathRole
import net.codesup.cbom.analysis.InterproceduralOptions
import net.codesup.cbom.analysis.MethodSignature
import net.codesup.cbom.build.BuildGeneration
import net.codesup.cbom.build.BuildGenerationRequest
import net.codesup.cbom.build.ResolvedBuildEdge
import net.codesup.cbom.build.mavenIdentity
import net.codesup.cbom.scanner.AnalysisBoundary
import net.codesup.cbom.scanner.ImplementationTraceOptions
import org.bouncycastle.crypto.digests.SHA3Digest
import org.cyclonedx.Version
import org.cyclonedx.parsers.JsonParser
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.io.TempDir
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.UUID
import javax.tools.ToolProvider
import kotlin.test.*

/**
 * Explicitly invoked against CBOMkit on Cressida or the VPS.
 * Uploaded synthetic fixture records have unique versioned PURLs and are retained for UI inspection.
 */
@Tag("cbomkit-live")
class CbomkitLiveIntegrationTest {
    private val config = when (System.getenv("CBOMKIT_TARGET") ?: "cressida") {
        "cressida" -> MnemosyneConfig(URI.create("http://cbomkit.fornax.arpa"), allowInsecureHttp = true)
        "vps" -> MnemosyneConfig(URI.create("https://cbomkit.codesup.net"),
            authentication = UploadAuthentication.Basic(requiredCredential("CBOMKIT_BASIC_USERNAME"),
                requiredCredential("CBOMKIT_BASIC_PASSWORD")))
        else -> error("CBOMKIT_TARGET must be cressida or vps")
    }
    private val origin = config.baseUrl
    private val mapper = ObjectMapper()

    @Test
    fun `repository and full frontend are reachable with matching CORS configuration`() {
        httpClient().use { http ->
            val health = get(http, origin.resolve("/api"), origin.toString())
            assertEquals(200, health.statusCode(), "CBOMkit API at $origin is unavailable")
            assertEquals("ok", mapper.readTree(health.body()).path("status").asText())
            assertEquals(origin.toString(), health.headers().firstValue("Access-Control-Allow-Origin").orElse(null))
            val page = get(http, origin.resolve("/"))
            assertEquals(200, page.statusCode())
            assertTrue(page.headers().firstValue("Content-Type").orElse("").contains("text/html"))
            assertTrue(page.body().contains("<html", ignoreCase = true))
        }
    }

    @Test
    fun `scan JCA and Bouncy Castle bytecode then store and retrieve complete CycloneDX 1_7 CBOM`(@TempDir temp: Path) {
        val application = mavenIdentity("net.codesup.cbom.test", "live-jvm-fixture", UUID.randomUUID().toString())
        val bcJar = Path.of(SHA3Digest::class.java.protectionDomain.codeSource.location.toURI())
        val bcVersion = requireNotNull(System.getProperty("cbomkit.fixture.bouncycastle.version"))
        val bc = mavenIdentity("org.bouncycastle", "bcprov-jdk18on", bcVersion)
        val clientClasses = compileFixture(temp, bcJar)
        val result = BuildGeneration.generate(BuildGenerationRequest(
            application,
            Classpath(listOf(
                ClasspathEntry(clientClasses, application, ClasspathRole.APPLICATION),
                ClasspathEntry(bcJar, bc, ClasspathRole.RUNTIME_DEPENDENCY),
            )),
            listOf(ResolvedBuildEdge(null, bcJar)),
            temp.resolve("cbom.json"),
            boundary = AnalysisBoundary(trace = ImplementationTraceOptions(traceJdkBodies = false),
                interprocedural = InterproceduralOptions(enabled = true, entryPoints = setOf(
                    MethodSignature("fixture/LocalCrypto", "use", "(ZLfixture/LocalCrypto\$DigestSource;)V")))),
        ))

        val submitted = mapper.readTree(Files.readString(result.output))
        assertTrue(JsonParser().validate(Files.readString(result.output), Version.VERSION_17).isEmpty())
        val serial = submitted.path("serialNumber").asText()
        assertTrue(serial.startsWith("urn:uuid:"))
        assertEquals(4, UUID.fromString(serial.removePrefix("urn:uuid:")).version())
        val crypto = submitted.path("components").filter { it.path("type").asText() == "cryptographic-asset" }
        val names = crypto.map { it.path("name").asText() }.toSet()
        assertTrue(names.containsAll(setOf("SHA-256", "SHA3-256", "SHA-384", "SHA-512", "ML-KEM-768", "TLS 1.3")), names.toString())
        assertTrue(crypto.any { it.at("/evidence/occurrences").size() > 0 })
        val findings = submitted.path("properties").filter { it.path("name").asText() == "net.codesup.cbom:finding" }
            .map { mapper.readTree(it.path("value").asText()) }
        assertTrue(findings.any { it.at("/algorithm/status").asText() == "ALTERNATIVES" })
        assertTrue(findings.any { it.at("/occurrence/invocation/caller/owner").asText() == "fixture/LocalCrypto" })
        assertEquals("5", submitted.path("properties").single { it.path("name").asText() == "net.codesup.cbom:evidence-version" }.path("value").asText())
        assertTrue(findings.any { it.at("/algorithmSource/argument/evidence/value/type").asText() == "SYMBOL" })
        assertTrue(findings.any { it.path("parameters").any { parameter -> parameter.at("/evidence/value/type").asText() == "TEXT_LIST" } })
        assertTrue(findings.any { it.at("/occurrence/invocation/context/rootKind").asText() == "DECLARED_ENTRYPOINT" })
        assertTrue(findings.any { it.at("/algorithm/reason").asText() == "UNCERTAIN_DISPATCH" &&
            it.at("/occurrence/invocation/arguments/0/evidence/status").asText() == "PARTIAL" })

        // Full JSON tree equality covers the CycloneDX asset graph, occurrences and every
        // custom finding, including inferred arguments, provenance and uncertainty.
        uploadAndReadBack(result.output, requireNotNull(application.purl), submitted)
    }

    @Test
    fun `store and retrieve a schema-valid CycloneDX 1_6 document unchanged`(@TempDir temp: Path) {
        val version = UUID.randomUUID().toString()
        val identifier = "pkg:maven/net.codesup.cbom.test/live-legacy-fixture@$version"
        val file = temp.resolve("cbom-1.6.json")
        Files.writeString(file, """
            {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"serialNumber":"urn:uuid:${UUID.randomUUID()}",
             "metadata":{"component":{"type":"application","group":"net.codesup.cbom.test",
             "name":"live-legacy-fixture","version":"$version","purl":"$identifier"}}}
        """.trimIndent())
        val json = Files.readString(file)
        assertTrue(JsonParser().validate(json, Version.VERSION_16).isEmpty())
        uploadAndReadBack(file, identifier, mapper.readTree(json))
    }

    private fun uploadAndReadBack(file: Path, identifier: String, submitted: JsonNode) {
        // Use the production uploader with the selected deployment and PURL-derived identifier.
        val receipt = MnemosyneClient(config).use { it.upload(file) }
        assertEquals(200, receipt.statusCode)
        assertEquals(identifier, receipt.projectIdentifier)
        assertEquals(1, receipt.attempts)
        val encoded = URLEncoder.encode(identifier, Charsets.UTF_8).replace("+", "%20")
        httpClient().use { http ->
            val response = get(http, origin.resolve("/api/v1/cbom/$encoded"))
            assertEquals(200, response.statusCode())
            val stored = mapper.readTree(response.body())
            assertEquals(identifier, stored.path("projectIdentifier").asText())
            assertEquals(submitted, stored.path("bom"), "Repository did not preserve the submitted CBOM")
            val list = get(http, origin.resolve("/api/v1/cbom/last/10"))
            assertEquals(200, list.statusCode())
            assertTrue(mapper.readTree(list.body()).any { it.path("projectIdentifier").asText() == identifier },
                "Uploaded fixture is not visible in the repository's recent inventory")
        }
        println("Stored and verified: $identifier")
    }

    private fun compileFixture(temp: Path, bcJar: Path): Path {
        val source = Files.createDirectories(temp.resolve("src/fixture")).resolve("LocalCrypto.java")
        Files.writeString(source, """
            package fixture;
            import java.security.MessageDigest;
            import java.security.SecureRandom;
            import javax.net.ssl.SSLContext;
            import org.bouncycastle.crypto.digests.SHA3Digest;
            import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
            import org.bouncycastle.crypto.params.MLKEMParameters;
            public final class LocalCrypto {
                public interface DigestSource { String algorithm(); }
                public static class FixedDigest implements DigestSource { public String algorithm() { return "SHA-256"; } }
                public static void use(boolean alternate, DigestSource external) throws Exception {
                    MessageDigest.getInstance("SHA-256").digest();
                    int digestBits = 256;
                    new SHA3Digest(digestBits).getDigestSize();
                    String algorithm = alternate ? "SHA-384" : "SHA-512";
                    MessageDigest.getInstance(algorithm).digest();
                    new MLKEMKeyGenerationParameters(new SecureRandom(), MLKEMParameters.ml_kem_768);
                    SSLContext.getInstance("TLSv1.3").createSSLEngine().setEnabledProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
                    DigestSource source = alternate ? new FixedDigest() : external;
                    MessageDigest.getInstance(source.algorithm()).digest();
                }
            }
        """.trimIndent())
        val classes = Files.createDirectories(temp.resolve("classes"))
        // Pass explicitly identified application output and BC JAR to the scanner, not the test runner's classpath.
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler())
        assertEquals(0, compiler.run(null, null, null, "--release", "17", "-g", "-parameters",
            "-classpath", bcJar.toString(), "-d", classes.toString(), source.toString()))
        return classes
    }

    private fun httpClient(): HttpClient = HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .connectTimeout(Duration.ofSeconds(10)).followRedirects(HttpClient.Redirect.NEVER).build()

    private fun get(http: HttpClient, uri: URI, origin: String? = null): HttpResponse<String> {
        val request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(30)).GET()
        if (origin != null) request.header("Origin", origin)
        for ((key, value) in config.authentication.headers()) request.header(key, value)
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString())
    }

    private fun requiredCredential(name: String): String = requireNotNull(System.getenv(name)?.takeIf { it.isNotBlank() }) {
        "Set $name to run the live integration tests against the VPS"
    }
}
