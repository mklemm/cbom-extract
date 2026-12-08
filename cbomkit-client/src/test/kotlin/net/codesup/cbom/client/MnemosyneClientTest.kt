package net.codesup.cbom.client

import com.sun.net.httpserver.HttpServer
import net.codesup.cbom.analysis.*
import net.codesup.cbom.export.CbomExportInput
import net.codesup.cbom.export.CycloneDxExporter
import net.codesup.cbom.model.*
import org.junit.jupiter.api.io.TempDir
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.net.URLDecoder
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.HexFormat
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import kotlin.test.*

class MnemosyneClientTest {
    private val purl = "pkg:maven/example/demo@1.2.3"
    private val clock = Clock.fixed(Instant.parse("2026-01-01T12:00:00Z"), ZoneOffset.UTC)
    private val fastRetry = RetryPolicy(3, Duration.ofMillis(100), Duration.ofSeconds(4))

    @Test
    fun `upload the exact Phase 5 file with a versioned PURL in one encoded path segment`(@TempDir temp: Path) {
        val file = cbomWithEvidence(temp)
        val bytes = Files.readAllBytes(file)
        assertTrue(bytes.toString(Charsets.UTF_8).contains("net.codesup.cbom:finding"))
        MockServer { _, _ -> Reply(200) }.use { server ->
            val config = MnemosyneConfig(server.baseUrl)
            val result = MnemosyneClient(config).use { it.upload(file) }
            assertEquals(200, result.statusCode)
            assertEquals(purl, result.projectIdentifier)
            assertEquals(1, result.attempts)
            assertEquals(bytes.size, result.byteCount)
            assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)), result.sha256)
            assertFalse(result.earlierDeliveryUncertain)
            val request = server.requests.single()
            assertEquals("POST", request.method)
            assertEquals("/api/v1/cbom/pkg%3Amaven%2Fexample%2Fdemo%401.2.3", request.path)
            assertNull(request.query)
            assertEquals("application/json", request.header("Content-Type"))
            assertNull(request.header("Authorization"))
            assertNull(request.header("Upgrade"), "Plain HTTP uploads must avoid cleartext HTTP/2 upgrades")
            assertContentEquals(bytes, request.body)
            assertContentEquals(bytes, Files.readAllBytes(file))
        }
    }

    @Test
    fun `explicit identifiers preserve reserved characters and UTF-8 without changing path or query`(@TempDir temp: Path) {
        val file = cbom(temp, null)
        val identifier = "pkg:maven/example/demo%2Fvariant@1.2.3?classifier=tests+extra#folder/ä"
        MockServer { _, _ -> Reply(200) }.use { server ->
            val config = MnemosyneConfig(URI.create("${server.baseUrl}/cbomkit/"), UploadAuthentication.Bearer("dummy-token"))
            val result = MnemosyneClient(config).use { it.upload(file, identifier) }
            val request = server.requests.single()
            assertEquals(identifier, result.projectIdentifier)
            assertEquals("/cbomkit/api/v1/cbom/pkg%3Amaven%2Fexample%2Fdemo%252Fvariant%401.2.3%3Fclassifier%3Dtests%2Bextra%23folder%2F%C3%A4",
                request.path)
            assertEquals(identifier, URLDecoder.decode(request.path.substringAfterLast('/'), Charsets.UTF_8))
            assertNull(request.query)
            assertEquals("Bearer dummy-token", request.header("Authorization"))
        }
    }

    @Test
    fun `basic and multiple custom authentication headers are configurable and redacted`(@TempDir temp: Path) {
        val file = cbom(temp)
        MockServer { _, _ -> Reply(200) }.use { server ->
            val basic = MnemosyneConfig(server.baseUrl, UploadAuthentication.Basic("fixture-user", "fixture-password"))
            MnemosyneClient(basic).use { it.upload(file) }
            val custom = MnemosyneConfig(server.baseUrl, UploadAuthentication.Headers(mapOf(
                "X-Api-Key" to { "fixture-api-key" },
                "X-Client-Secret" to { "fixture-client-secret" },
            )))
            MnemosyneClient(custom).use { it.upload(file) }
            val encoded = Base64.getEncoder().encodeToString("fixture-user:fixture-password".toByteArray())
            assertEquals("Basic $encoded", server.requests[0].header("Authorization"))
            assertEquals("fixture-api-key", server.requests[1].header("X-Api-Key"))
            assertEquals("fixture-client-secret", server.requests[1].header("X-Client-Secret"))
            assertNull(server.requests[1].header("Authorization"))
            for (secret in listOf("fixture-password", "fixture-user", "fixture-api-key", "fixture-client-secret", encoded))
                assertFalse((basic.toString() + custom.toString()).contains(secret))
            assertFailsWith<IllegalArgumentException> { UploadAuthentication.Headers(mapOf("Content-Type" to { "wrong" })) }
            assertFailsWith<IllegalArgumentException> {
                UploadAuthentication.Headers(mapOf("X-Api-Key" to { "a" }, "x-api-key" to { "b" }))
            }
        }
    }

    @Test
    fun `retry throttling with both Retry-After formats and refresh credentials without changing body`(@TempDir temp: Path) {
        val file = cbom(temp)
        val bytes = Files.readAllBytes(file)
        val waits = mutableListOf<Duration>()
        var credentials = 0
        MockServer { _, attempt -> when (attempt) {
            1 -> Reply(429, mapOf("Retry-After" to "1"))
            2 -> Reply(429, mapOf("Retry-After" to "Thu, 01 Jan 2026 12:00:02 GMT"))
            else -> Reply(200)
        } }.use { server ->
            val config = MnemosyneConfig(server.baseUrl,
                UploadAuthentication.Bearer { "test_token_${++credentials}" }, retryPolicy = fastRetry)
            val result = MnemosyneClient(config, clock, waits::add).use { it.upload(file) }
            assertEquals(3, result.attempts)
            assertFalse(result.earlierDeliveryUncertain)
            assertEquals(listOf(Duration.ofSeconds(1), Duration.ofSeconds(2)), waits)
            assertEquals(listOf("Bearer test_token_1", "Bearer test_token_2", "Bearer test_token_3"),
                server.requests.map { it.header("Authorization") })
            assertTrue(server.requests.all { request -> request.path == server.requests[0].path &&
                request.body.contentEquals(bytes) && request.method == "POST" })
            assertContentEquals(bytes, Files.readAllBytes(file))
        }
    }

    @Test
    fun `retry backoff caps and exhaustion are bounded and long server waits are not shortened`(@TempDir temp: Path) {
        val file = cbom(temp)
        val waits = mutableListOf<Duration>()
        MockServer { _, _ -> Reply(429, mapOf("Retry-After" to "invalid")) }.use { server ->
            val policy = RetryPolicy(4, Duration.ofMillis(100), Duration.ofMillis(200))
            val error = MnemosyneClient(MnemosyneConfig(server.baseUrl, retryPolicy = policy), clock, waits::add).use {
                assertFailsWith<MnemosyneUploadException> { it.upload(file) }
            }
            assertEquals(429, error.statusCode)
            assertEquals(4, error.attempts)
            assertEquals(DeliveryStatus.REJECTED, error.delivery)
            assertEquals(RetryStopReason.ATTEMPTS_EXHAUSTED, error.retryStopReason)
            assertEquals(listOf(100L, 200L, 200L), waits.map { it.toMillis() })
            assertEquals(4, server.requests.size)
        }
        waits.clear()
        MockServer { _, _ -> Reply(429, mapOf("Retry-After" to "999999999999999999999999")) }.use { server ->
            val error = MnemosyneClient(MnemosyneConfig(server.baseUrl, retryPolicy = fastRetry), clock, waits::add).use {
                assertFailsWith<MnemosyneUploadException> { it.upload(file) }
            }
            assertEquals(RetryStopReason.RETRY_AFTER_EXCEEDS_LIMIT, error.retryStopReason)
            assertEquals(1, server.requests.size)
            assertTrue(waits.isEmpty())
        }
    }

    @Test
    fun `possibly committed server errors require explicit replay opt-in`(@TempDir temp: Path) {
        val file = cbom(temp)
        MockServer { _, attempt -> if (attempt <= 2) Reply(503) else Reply(200) }.use { server ->
            val defaultError = MnemosyneClient(MnemosyneConfig(server.baseUrl, retryPolicy = fastRetry), clock, {}).use {
                assertFailsWith<MnemosyneUploadException> { it.upload(file) }
            }
            assertEquals(503, defaultError.statusCode)
            assertEquals(DeliveryStatus.UNKNOWN, defaultError.delivery)
            assertEquals(RetryStopReason.NOT_RETRYABLE, defaultError.retryStopReason)
            assertEquals(1, server.requests.size)
            val policy = fastRetry.copy(retryAmbiguousFailures = true)
            val waits = mutableListOf<Duration>()
            val successful = MnemosyneClient(MnemosyneConfig(server.baseUrl, retryPolicy = policy), clock, waits::add).use {
                it.upload(file)
            }
            assertEquals(2, successful.attempts)
            assertTrue(successful.earlierDeliveryUncertain)
            assertEquals(listOf(policy.initialBackoff), waits)
            assertEquals(3, server.requests.size)
        }
        MockServer { _, attempt -> Reply(if (attempt == 1) 504 else 401) }.use { server ->
            val error = MnemosyneClient(MnemosyneConfig(server.baseUrl, retryPolicy = fastRetry.copy(retryAmbiguousFailures = true)),
                clock, {}).use { assertFailsWith<MnemosyneUploadException> { it.upload(file) } }
            assertEquals(401, error.statusCode)
            assertEquals(2, error.attempts)
            assertEquals(DeliveryStatus.UNKNOWN, error.delivery) // The first attempt may have stored.
        }
    }

    @Test
    fun `nonretryable response body cannot leak credentials or overwrite the CBOM`(@TempDir temp: Path) {
        val file = cbom(temp)
        val original = Files.readAllBytes(file)
        val secret = "dummy-private-token"
        val statuses = listOf(400, 401, 403, 404, 409, 422)
        MockServer { _, attempt -> Reply(statuses.getOrElse(attempt - 1) { 500 }, body = "echo: $secret") }.use { server ->
            val configuration = MnemosyneConfig(server.baseUrl, UploadAuthentication.Bearer(secret),
                retryPolicy = fastRetry.copy(retryAmbiguousFailures = true))
            MnemosyneClient(configuration, clock, {}).use { client ->
                for (status in statuses) {
                    val error = assertFailsWith<MnemosyneUploadException> { client.upload(file) }
                    assertEquals(status, error.statusCode)
                    assertEquals(1, error.attempts)
                    assertEquals(DeliveryStatus.REJECTED, error.delivery)
                    assertFalse(error.stackTraceToString().contains(secret))
                    assertNull(error.cause)
                }
            }
            assertEquals(statuses.size, server.requests.size)
            assertContentEquals(original, Files.readAllBytes(file))
        }
    }

    @Test
    fun `never follow a redirect with credentials or treat asynchronous acceptance as storage acknowledgement`(@TempDir temp: Path) {
        val file = cbom(temp)
        MockServer { _, _ -> Reply(200) }.use { target ->
            MockServer { _, attempt -> if (attempt == 1) Reply(307, mapOf("Location" to "${target.baseUrl}/redirect"))
                else Reply(202) }.use { origin ->
                MnemosyneClient(MnemosyneConfig(origin.baseUrl, UploadAuthentication.Bearer("dummy-token"),
                    retryPolicy = fastRetry.copy(retryAmbiguousFailures = true)), clock, {}).use { client ->
                    val redirect = assertFailsWith<MnemosyneUploadException> { client.upload(file) }
                    assertEquals(307, redirect.statusCode)
                    assertEquals(1, redirect.attempts)
                    val asynchronous = assertFailsWith<MnemosyneUploadException> { client.upload(file) }
                    assertEquals(202, asynchronous.statusCode)
                    assertEquals(DeliveryStatus.UNKNOWN, asynchronous.delivery)
                }
                assertEquals(2, origin.requests.size)
                assertTrue(target.requests.isEmpty())
            }
        }
    }

    @Test
    fun `connection failures may retry but a request timeout does not replay by default`(@TempDir temp: Path) {
        val file = cbom(temp)
        val port = ServerSocket().use { socket ->
            socket.bind(InetSocketAddress("127.0.0.1", 0))
            socket.localPort
        }
        val waits = mutableListOf<Duration>()
        val unreachable = MnemosyneConfig(URI.create("http://127.0.0.1:$port"),
            connectTimeout = Duration.ofSeconds(1), retryPolicy = fastRetry)
        val connectionError = MnemosyneClient(unreachable, clock, waits::add).use {
            assertFailsWith<MnemosyneUploadException> { it.upload(file) }
        }
        assertEquals(UploadFailureKind.CONNECTION_FAILED, connectionError.kind)
        assertEquals(DeliveryStatus.NOT_SENT, connectionError.delivery)
        assertEquals(3, connectionError.attempts)
        assertEquals(listOf(100L, 200L), waits.map { it.toMillis() })

        MockServer { _, _ -> Reply(200, delayMillis = 2_000) }.use { server ->
            val timeout = MnemosyneConfig(server.baseUrl, requestTimeout = Duration.ofMillis(500), retryPolicy = fastRetry)
            val error = MnemosyneClient(timeout, clock, {}).use {
                assertFailsWith<MnemosyneUploadException> { it.upload(file) }
            }
            assertEquals(UploadFailureKind.REQUEST_TIMEOUT, error.kind)
            assertEquals(1, error.attempts)
            assertEquals(DeliveryStatus.UNKNOWN, error.delivery)
            assertEquals(1, server.requests.size)
        }
    }

    @Test
    fun `invalid missing oversized or unversioned documents are never sent`(@TempDir temp: Path) {
        val file = cbom(temp)
        val invalid = temp.resolve("invalid.json").also { Files.writeString(it, "{dummy-secret-not-json}") }
        val schemaInvalid = temp.resolve("invalid-cbom.json").also {
            Files.writeString(it, """{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"invalid","name":"x"}]}""")
        }
        val wrongVersion = temp.resolve("old.json").also {
            Files.writeString(it, """{"bomFormat":"CycloneDX","specVersion":"1.5","version":1}""")
        }
        val versionless = cbom(temp, "pkg:maven/example/demo", "unversioned.json")
        val missingPurl = cbom(temp, null, "missing-purl.json")
        val invalidEncoding = temp.resolve("not-utf8.json").also { Files.write(it, byteArrayOf(0xc3.toByte(), 0x28)) }
        MockServer { _, _ -> Reply(200) }.use { server ->
            MnemosyneClient(MnemosyneConfig(server.baseUrl)).use { client ->
                for ((path, kind) in listOf(
                    temp.resolve("not-found.json") to UploadFailureKind.FILE_UNREADABLE,
                    temp to UploadFailureKind.FILE_UNREADABLE,
                    invalid to UploadFailureKind.INVALID_CBOM,
                    schemaInvalid to UploadFailureKind.INVALID_CBOM,
                    invalidEncoding to UploadFailureKind.INVALID_CBOM,
                    wrongVersion to UploadFailureKind.UNSUPPORTED_SPEC_VERSION,
                    versionless to UploadFailureKind.PROJECT_IDENTIFIER,
                    missingPurl to UploadFailureKind.PROJECT_IDENTIFIER,
                )) {
                    val error = assertFailsWith<MnemosyneUploadException> { client.upload(path) }
                    assertEquals(kind, error.kind)
                    assertEquals(0, error.attempts)
                    assertFalse(error.stackTraceToString().contains("dummy-secret-not-json"))
                }
                for (identifier in listOf(".", "..", "", "invalid\nidentifier"))
                    assertEquals(UploadFailureKind.PROJECT_IDENTIFIER,
                        assertFailsWith<MnemosyneUploadException> { client.upload(file, identifier) }.kind)
            }
            val limited = MnemosyneConfig(server.baseUrl, maxCbomBytes = 10)
            MnemosyneClient(limited).use { client ->
                assertEquals(UploadFailureKind.FILE_TOO_LARGE,
                    assertFailsWith<MnemosyneUploadException> { client.upload(file) }.kind)
            }
            assertTrue(server.requests.isEmpty())
        }
    }

    @Test
    fun `accept schema-valid 1_6 CBOM without conversion and permit a deployment version restriction`(@TempDir temp: Path) {
        val file = temp.resolve("cbom-1.6.json")
        val contents = """{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","name":"demo","purl":"$purl"}}}"""
        Files.writeString(file, contents)
        MockServer { _, _ -> Reply(200) }.use { server ->
            MnemosyneClient(MnemosyneConfig(server.baseUrl, allowedSpecVersions = setOf("1.6"))).use { it.upload(file) }
            assertContentEquals(contents.toByteArray(Charsets.UTF_8), server.requests.single().body)
            MnemosyneClient(MnemosyneConfig(server.baseUrl, allowedSpecVersions = setOf("1.7"))).use {
                assertEquals(UploadFailureKind.UNSUPPORTED_SPEC_VERSION,
                    assertFailsWith<MnemosyneUploadException> { it.upload(file) }.kind)
            }
            assertEquals(1, server.requests.size)
        }
    }

    @Test
    fun `secret-provider and invalid credential errors are sanitized before any request`(@TempDir temp: Path) {
        val file = cbom(temp)
        val secrets = listOf("sensitive-secret-provider-value", "dummy-secret-header")
        MockServer { _, _ -> Reply(200) }.use { server ->
            for (auth in listOf(
                UploadAuthentication.Bearer { error(secrets[0]) },
                UploadAuthentication.Headers(mapOf("X-Key" to { "${secrets[1]}\r\nUnexpected: injected" })),
            )) {
                val config = MnemosyneConfig(server.baseUrl, auth)
                val error = MnemosyneClient(config).use { assertFailsWith<MnemosyneUploadException> { it.upload(file) } }
                assertEquals(UploadFailureKind.AUTHENTICATION_CONFIGURATION, error.kind)
                assertEquals(DeliveryStatus.NOT_SENT, error.delivery)
                assertTrue(secrets.none { error.stackTraceToString().contains(it) || config.toString().contains(it) })
            }
            assertTrue(server.requests.isEmpty())
        }
        assertFailsWith<IllegalArgumentException> { MnemosyneConfig(URI.create("http://example.test")) }
        assertFailsWith<IllegalArgumentException> { MnemosyneConfig(URI.create("https://user:password@example.test")) }
        assertFailsWith<IllegalArgumentException> { MnemosyneConfig(URI.create("https://example.test?q=secret")) }
        assertFailsWith<IllegalArgumentException> { RetryPolicy(maxAttempts = 0) }
    }

    @Test
    fun `interruption stops retry and preserves the interrupt flag`(@TempDir temp: Path) {
        val file = cbom(temp)
        MockServer { _, _ -> Reply(429) }.use { server ->
            MnemosyneClient(MnemosyneConfig(server.baseUrl, retryPolicy = fastRetry), clock,
                { throw InterruptedException() }).use { client ->
                try {
                    val error = assertFailsWith<MnemosyneUploadException> { client.upload(file) }
                    assertEquals(UploadFailureKind.INTERRUPTED, error.kind)
                    assertEquals(1, error.attempts)
                    assertTrue(Thread.currentThread().isInterrupted)
                    assertEquals(1, server.requests.size)
                } finally {
                    Thread.interrupted()
                }
            }
        }
    }

    @Test
    fun `standalone task configuration reads credentials only from supplied environment`(@TempDir temp: Path) {
        val file = cbom(temp)
        val output = mutableListOf<String>()
        val errors = mutableListOf<String>()
        val token = "dummy-env-token"
        MockServer { _, _ -> Reply(200) }.use { server ->
            val environment = mapOf(
                "CBOMKIT_BASE_URL" to server.baseUrl.toString(),
                "CBOMKIT_CBOM_FILE" to file.toString(),
                "CBOMKIT_AUTH_MODE" to "bearer",
                "CBOMKIT_BEARER_TOKEN" to token,
                "CBOMKIT_MAX_ATTEMPTS" to "1",
            )
            assertEquals(0, runUpload(environment::get, output::add, errors::add))
            assertEquals("Bearer $token", server.requests.single().header("Authorization"))
            assertTrue(output.single().contains("HTTP 200"))
            assertTrue(errors.isEmpty())
            val invalid = environment + ("CBOMKIT_BASE_URL" to "http://user:$token@localhost:12345")
            assertEquals(2, runUpload(invalid::get, output::add, errors::add))
            val noToken = environment - "CBOMKIT_BEARER_TOKEN"
            assertEquals(1, runUpload(noToken::get, output::add, errors::add))
            assertFalse((output + errors).any { it.contains(token) })
            assertEquals(1, server.requests.size)
            val headers = environment - "CBOMKIT_BEARER_TOKEN" + mapOf(
                "CBOMKIT_AUTH_MODE" to "header",
                "CBOMKIT_AUTH_HEADERS_JSON" to """{"X-Test-Key":"dummy-header-one","X-Test-Secret":"dummy-header-two"}""",
            )
            assertEquals(0, runUpload(headers::get, output::add, errors::add))
            assertEquals("dummy-header-one", server.requests.last().header("X-Test-Key"))
            assertEquals("dummy-header-two", server.requests.last().header("X-Test-Secret"))
            assertFalse((output + errors).any { it.contains("dummy-header-") })
        }
    }

    private fun cbom(temp: Path, componentPurl: String? = purl, name: String = "cbom.json"): Path =
        CycloneDxExporter().write(CbomExportInput(ComponentIdentity("example", "demo", "1.2.3", componentPurl),
            CryptoInventory()), temp.resolve(name))

    private fun cbomWithEvidence(temp: Path): Path {
        val application = ComponentIdentity("example", "demo", "1.2.3", purl)
        val artifact = ArtifactProvenance("JAR", "/fixture/demo.jar", "a".repeat(64), application, ClasspathRole.APPLICATION)
        val method = MethodSignature("java/security/MessageDigest", "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;")
        val caller = MethodSignature("fixture/Demo", "calculate", "()V")
        val argument = InvocationArgument(0, "Ljava/lang/String;", ArgumentEvidence.Known(MetadataValue.Text("SHA-256")),
            parameterName = FormalParameterName("algorithm", ParameterNameSource.METHOD_PARAMETERS),
            origins = setOf(ArgumentOrigin.Literal(0)))
        val invocation = Invocation(caller, 1, "Demo.java", 10, method, InvocationKind.STATIC, ApiMatch(method, setOf("jdk")),
            listOf(argument), methodEntryReachable = true)
        val occurrence = CryptoOccurrence(artifact, "fixture/Demo.class", invocation, OccurrenceOrigin.CLIENT_REFERENCE)
        val algorithm = CryptoAlgorithm("SHA-256", "SHA-2", CryptoPrimitive.HASH, outputSizeBits = 256)
        val rule = RulePackInfo("fixture-rule", "1.0", emptyList())
        val finding = CryptoFinding(occurrence.copy(clientEntryPointIds = setOf(occurrence.id)),
            RuleReference(rule, "digest-factory", "fixture API"), CryptoService.DIGEST, ProcedureRole.FACTORY,
            ProcedureNormalization(AlgorithmEvidence.Known(algorithm), AlgorithmSource.Argument(argument),
                listOf(NormalizedParameter(ParameterRole.ALGORITHM, argument.evidence, argument))))
        val inventory = CryptoInventory(listOf(CryptoAsset(algorithm, listOf(AssetEvidence(finding.id, CandidateCertainty.KNOWN)))),
            listOf(finding), rulePacks = listOf(rule))
        return CycloneDxExporter().write(CbomExportInput(application, inventory, listOf(artifact)), temp.resolve("with-evidence.json"))
    }

    private data class Request(val method: String, val path: String, val query: String?,
                               val headers: Map<String, List<String>>, val body: ByteArray) {
        fun header(name: String): String? = headers[name.lowercase(Locale.ROOT)]?.firstOrNull()
    }
    private data class Reply(val status: Int, val headers: Map<String, String> = emptyMap(),
                             val body: String = "", val delayMillis: Long = 0)

    /** Real HTTP traffic to a private, ephemeral loopback socket. No external service or credentials. */
    private class MockServer(respond: (Request, Int) -> Reply) : AutoCloseable {
        private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        private val executor = Executors.newCachedThreadPool { task -> Thread(task, "mnemosyne-mock").apply { isDaemon = true } }
        val requests = CopyOnWriteArrayList<Request>()
        val baseUrl = URI.create("http://127.0.0.1:${server.address.port}")

        init {
            server.executor = executor
            server.createContext("/") { exchange ->
                exchange.use {
                    val request = Request(exchange.requestMethod, exchange.requestURI.rawPath, exchange.requestURI.rawQuery,
                        exchange.requestHeaders.mapKeys { it.key.lowercase(Locale.ROOT) }, exchange.requestBody.readAllBytes())
                    requests.add(request)
                    val reply = respond(request, requests.size)
                    if (reply.delayMillis > 0) Thread.sleep(reply.delayMillis)
                    for ((name, value) in reply.headers) exchange.responseHeaders.add(name, value)
                    val bytes = reply.body.toByteArray(Charsets.UTF_8)
                    exchange.sendResponseHeaders(reply.status, if (bytes.isEmpty()) -1 else bytes.size.toLong())
                    if (bytes.isNotEmpty()) exchange.responseBody.write(bytes)
                }
            }
            server.start()
        }

        override fun close() {
            server.stop(0)
            executor.shutdownNow()
        }
    }
}
