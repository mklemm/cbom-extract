package net.codesup.cbom.client

import java.net.URI
import java.time.Duration
import java.util.Locale

/**
 * POST replaces a stored record in the reference implementation and is not guaranteed
 * idempotent. By default retry only throttling and failures establishing a connection.
 */
data class RetryPolicy(
    val maxAttempts: Int = 3,
    val initialBackoff: Duration = Duration.ofMillis(250),
    val maxBackoff: Duration = Duration.ofSeconds(10),
    /** Explicitly accept the risk that a timed-out/failing POST may have been stored already. */
    val retryAmbiguousFailures: Boolean = false,
) {
    init {
        require(maxAttempts in 1..10) { "maxAttempts must be between 1 and 10" }
        require(!initialBackoff.isNegative && initialBackoff <= maxBackoff &&
            maxBackoff <= Duration.ofMinutes(5)) { "Invalid retry backoff bounds" }
    }
}

data class MnemosyneConfig(
    /** Server origin, optionally followed by a deployment mount prefix, not the /api endpoint. */
    val baseUrl: URI,
    val authentication: UploadAuthentication = UploadAuthentication.None,
    val connectTimeout: Duration = Duration.ofSeconds(10),
    val requestTimeout: Duration = Duration.ofSeconds(60),
    val retryPolicy: RetryPolicy = RetryPolicy(),
    val maxCbomBytes: Int = 128 * 1024 * 1024,
    val allowedSpecVersions: Set<String> = setOf("1.6", "1.7"),
    /** HTTP on literal loopback/localhost is allowed for development; other HTTP requires opt-in. */
    val allowInsecureHttp: Boolean = false,
) {
    init {
        val scheme = baseUrl.scheme?.lowercase(Locale.ROOT)
        val host = baseUrl.host?.lowercase(Locale.ROOT)
        require(scheme in setOf("http", "https") && !host.isNullOrBlank() &&
            baseUrl.userInfo == null && baseUrl.rawQuery == null && baseUrl.rawFragment == null &&
            (baseUrl.port == -1 || baseUrl.port in 1..65535) && baseUrl.normalize() == baseUrl) {
            "Expected an absolute HTTP(S) server URL, without credentials, query, fragment or dot segments"
        }
        require(scheme == "https" || host in setOf("localhost", "127.0.0.1", "::1", "[::1]") || allowInsecureHttp) {
            "HTTPS is required for non-loopback upload destinations unless explicitly overridden"
        }
        require(!connectTimeout.isNegative && !connectTimeout.isZero &&
            !requestTimeout.isNegative && !requestTimeout.isZero) { "Timeouts must be positive" }
        require(maxCbomBytes in 1 until Int.MAX_VALUE) { "Invalid maximum CBOM file size" }
        require(allowedSpecVersions.isNotEmpty() && allowedSpecVersions.all { it in SUPPORTED_SPEC_VERSIONS }) {
            "Supported CycloneDX CBOM versions are 1.6 and 1.7"
        }
    }

    companion object {
        internal val SUPPORTED_SPEC_VERSIONS = setOf("1.6", "1.7")
    }
}
