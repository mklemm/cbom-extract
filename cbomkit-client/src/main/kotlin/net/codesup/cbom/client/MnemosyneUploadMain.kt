package net.codesup.cbom.client

import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.ObjectMapper
import java.net.URI
import java.nio.file.Path
import java.time.Duration
import kotlin.system.exitProcess

/** Separate opt-in CLI/build task. Secrets are supplied to its process, not as task arguments. */
fun main(args: Array<String>) {
    if (args.isNotEmpty()) {
        System.err.println("Configure uploadCbom using environment variables; see README.md.")
        exitProcess(2)
    }
    val result = runUpload(System::getenv, System.out::println, System.err::println)
    if (result != 0) exitProcess(result)
}

/** Shared environment-based upload workflow. Build adapters invoke only this explicit operation. */
fun runUpload(
    environment: (String) -> String?,
    stdout: (String) -> Unit,
    stderr: (String) -> Unit,
    defaultFile: Path = Path.of("build/reports/cbom.json"),
    baseDirectory: Path = Path.of("").toAbsolutePath(),
): Int {
    fun required(name: String): String = requireNotNull(environment(name)?.takeIf { it.isNotBlank() })
    fun number(name: String, default: Long): Long = environment(name)?.toLong() ?: default
    fun flag(name: String): Boolean = environment(name)?.toBooleanStrict() ?: false
    val configuration = try {
        val auth = when (environment("CBOMKIT_AUTH_MODE") ?: "none") {
            "none" -> UploadAuthentication.None
            "bearer" -> UploadAuthentication.Bearer { required("CBOMKIT_BEARER_TOKEN") }
            "basic" -> UploadAuthentication.Basic(required("CBOMKIT_BASIC_USERNAME")) { required("CBOMKIT_BASIC_PASSWORD") }
            "header" -> {
                val json = environment("CBOMKIT_AUTH_HEADERS_JSON")
                if (json == null) {
                    UploadAuthentication.Headers(mapOf(required("CBOMKIT_AUTH_HEADER_NAME") to
                        { required("CBOMKIT_AUTH_HEADER_VALUE") }))
                } else {
                    require(environment("CBOMKIT_AUTH_HEADER_NAME") == null && environment("CBOMKIT_AUTH_HEADER_VALUE") == null)
                    val node = ObjectMapper()
                        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
                        .readTree(json)
                    require(node != null && node.isObject)
                    val headers = node.properties().associate { (name, value) ->
                        require(value.isTextual)
                        name to { value.asText() }
                    }
                    UploadAuthentication.Headers(headers)
                }
            }
            else -> error("Invalid authentication mode")
        }
        val config = MnemosyneConfig(
            baseUrl = URI.create(required("CBOMKIT_BASE_URL")),
            authentication = auth,
            connectTimeout = Duration.ofSeconds(number("CBOMKIT_CONNECT_TIMEOUT_SECONDS", 10)),
            requestTimeout = Duration.ofSeconds(number("CBOMKIT_REQUEST_TIMEOUT_SECONDS", 60)),
            retryPolicy = RetryPolicy(
                maxAttempts = Math.toIntExact(number("CBOMKIT_MAX_ATTEMPTS", 3)),
                initialBackoff = Duration.ofMillis(number("CBOMKIT_INITIAL_BACKOFF_MS", 250)),
                maxBackoff = Duration.ofMillis(number("CBOMKIT_MAX_BACKOFF_MS", 10_000)),
                retryAmbiguousFailures = flag("CBOMKIT_RETRY_AMBIGUOUS_FAILURES"),
            ),
            maxCbomBytes = Math.toIntExact(number("CBOMKIT_MAX_CBOM_BYTES", 128L * 1024 * 1024)),
            allowedSpecVersions = environment("CBOMKIT_SPEC_VERSION")?.let(::setOf) ?: MnemosyneConfig.SUPPORTED_SPEC_VERSIONS,
            allowInsecureHttp = flag("CBOMKIT_ALLOW_INSECURE_HTTP"),
        )
        val file = baseDirectory.resolve(environment("CBOMKIT_CBOM_FILE")?.let(Path::of) ?: defaultFile).normalize()
        Triple(config, file, environment("CBOMKIT_PROJECT_IDENTIFIER"))
    } catch (_: Exception) {
        // URI parsing, invalid header names and external configuration providers can
        // throw messages containing user-supplied values. Keep them out of build logs.
        stderr("Invalid CBOMkit upload configuration. See README.md for supported environment variables.")
        return 2
    }
    val (config, file, identifier) = configuration
    return try {
        val result = MnemosyneClient(config).use { it.upload(file, identifier) }
        stdout("CBOM upload succeeded (HTTP ${result.statusCode}; attempts=${result.attempts}; bytes=${result.byteCount}; SHA-256=${result.sha256}).")
        if (result.earlierDeliveryUncertain)
            stdout("An earlier attempt had an uncertain storage outcome; the final POST was acknowledged.")
        0
    } catch (e: MnemosyneUploadException) {
        stderr(requireNotNull(e.message))
        1
    } catch (_: Exception) {
        stderr("Mnemosyne upload failed unexpectedly; the local CBOM was not modified.")
        1
    }
}
