package net.codesup.cbom.client

import java.io.IOException
import java.net.ConnectException
import java.net.URI
import java.net.UnknownHostException
import java.net.http.HttpClient
import java.net.http.HttpConnectTimeoutException
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpTimeoutException
import java.nio.file.Path
import java.time.Clock
import java.time.Duration
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import javax.net.ssl.SSLException

/**
 * Explicit upload only, based on the CBOMkit 2.3.0 Store CBOM endpoint.
 * The reference implementation replaces an existing record under the project identifier.
 * No implicit publication, redirects, GET/DELETE, schema downgrade or credential logging.
 */
class MnemosyneClient internal constructor(
    private val config: MnemosyneConfig,
    private val clock: Clock,
    private val sleep: (Duration) -> Unit,
) : AutoCloseable {
    constructor(config: MnemosyneConfig) : this(config, Clock.systemUTC(), { Thread.sleep(it) })

    private val http = HttpClient.newBuilder()
        .connectTimeout(config.connectTimeout)
        .followRedirects(HttpClient.Redirect.NEVER)
        // Cleartext HTTP/2 upgrade requests can be rejected by reverse proxies.
        .version(if (config.baseUrl.scheme.equals("http", ignoreCase = true)) HttpClient.Version.HTTP_1_1
            else HttpClient.Version.HTTP_2)
        .build()
    private val payloadReader = CbomPayloadReader(config)

    /**
     * Upload a pre-existing, schema-valid CycloneDX JSON file, unmodified.
     * An explicit project identifier takes precedence; otherwise a versioned metadata
     * component PURL is required. The exact identifier and snapshot are used on every attempt.
     */
    fun upload(cbomFile: Path, projectIdentifier: String? = null): UploadResult {
        val payload = payloadReader.read(cbomFile, projectIdentifier)
        val endpoint = URI.create(config.baseUrl.toASCIIString().trimEnd('/') + STORE_PATH + payload.encodedIdentifier)
        val policy = config.retryPolicy
        var delivery = DeliveryStatus.NOT_SENT
        var backoff = policy.initialBackoff
        for (attempt in 1..policy.maxAttempts) {
            if (Thread.currentThread().isInterrupted)
                throw MnemosyneUploadException(UploadFailureKind.INTERRUPTED, attempt - 1, delivery = delivery)
            val failure = send(endpoint, payload.bytes)
            if (failure == null) {
                return UploadResult(payload.projectIdentifier, 200, attempt, payload.bytes.size, payload.sha256,
                    delivery == DeliveryStatus.UNKNOWN)
            }
            delivery = combine(delivery, failure.delivery)
            val stop = when {
                !failure.retryable -> RetryStopReason.NOT_RETRYABLE
                attempt == policy.maxAttempts -> RetryStopReason.ATTEMPTS_EXHAUSTED
                else -> null
            }
            if (stop != null) throw failure.exception(attempt, delivery, stop)
            val retryAfter = parseRetryAfter(failure.retryAfter)
            if (retryAfter != null && retryAfter > policy.maxBackoff)
                throw failure.exception(attempt, delivery, RetryStopReason.RETRY_AFTER_EXCEEDS_LIMIT)
            val delay = maxOf(backoff, retryAfter ?: Duration.ZERO)
            try {
                if (!delay.isZero) sleep(delay)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                throw MnemosyneUploadException(UploadFailureKind.INTERRUPTED, attempt, failure.statusCode, delivery)
            }
            backoff = minOf(backoff.multipliedBy(2), policy.maxBackoff)
        }
        error("Unreachable retry state")
    }

    private fun send(endpoint: URI, bytes: ByteArray): AttemptFailure? {
        val request = try {
            val builder = HttpRequest.newBuilder(endpoint)
                .timeout(config.requestTimeout)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(bytes))
            for ((name, value) in config.authentication.headers()) builder.header(name, value)
            builder.build()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return AttemptFailure(UploadFailureKind.INTERRUPTED, DeliveryStatus.NOT_SENT)
        } catch (_: Exception) {
            // A secret provider or HTTP header validation can throw an exception that
            // contains credentials. Do not retain it or its message.
            return AttemptFailure(UploadFailureKind.AUTHENTICATION_CONFIGURATION, DeliveryStatus.NOT_SENT)
        }
        val response = try {
            http.send(request, HttpResponse.BodyHandlers.ofInputStream())
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return AttemptFailure(UploadFailureKind.INTERRUPTED, DeliveryStatus.UNKNOWN)
        } catch (_: HttpConnectTimeoutException) {
            return AttemptFailure(UploadFailureKind.CONNECTION_FAILED, DeliveryStatus.NOT_SENT, retryable = true)
        } catch (_: ConnectException) {
            return AttemptFailure(UploadFailureKind.CONNECTION_FAILED, DeliveryStatus.NOT_SENT, retryable = true)
        } catch (_: UnknownHostException) {
            return AttemptFailure(UploadFailureKind.CONNECTION_FAILED, DeliveryStatus.NOT_SENT)
        } catch (_: HttpTimeoutException) {
            return AttemptFailure(UploadFailureKind.REQUEST_TIMEOUT, DeliveryStatus.UNKNOWN,
                retryable = config.retryPolicy.retryAmbiguousFailures)
        } catch (_: SSLException) {
            return AttemptFailure(UploadFailureKind.TLS_FAILURE, DeliveryStatus.UNKNOWN)
        } catch (_: IOException) {
            return AttemptFailure(UploadFailureKind.TRANSPORT_FAILURE, DeliveryStatus.UNKNOWN,
                retryable = config.retryPolicy.retryAmbiguousFailures)
        } catch (_: RuntimeException) {
            return AttemptFailure(UploadFailureKind.TRANSPORT_FAILURE, DeliveryStatus.UNKNOWN)
        }

        // The contract requires only a status; the server's potentially sensitive response
        // body is neither read into memory nor retained in an exception or log.
        try { response.body().close() } catch (_: IOException) { /* status already received */ }
        val status = response.statusCode()
        if (status == 200) return null
        val delivery = if (status in 400..499 && status != 408) DeliveryStatus.REJECTED else DeliveryStatus.UNKNOWN
        val retryable = status == 429 || (config.retryPolicy.retryAmbiguousFailures && status in AMBIGUOUS_TRANSIENT_STATUSES)
        return AttemptFailure(UploadFailureKind.HTTP_STATUS, delivery, status, retryable,
            response.headers().firstValue("Retry-After").orElse(null))
    }

    /** A valid Retry-After is a minimum wait. Do not retry early when it exceeds the budget. */
    private fun parseRetryAfter(header: String?): Duration? {
        val value = header?.trim() ?: return null
        if (value.isNotEmpty() && value.all { it in '0'..'9' })
            return Duration.ofSeconds(value.toLongOrNull() ?: Long.MAX_VALUE)
        return try {
            maxOf(Duration.ZERO, Duration.between(clock.instant(),
                ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant()))
        } catch (_: DateTimeParseException) {
            null // Fall back to the bounded exponential delay.
        }
    }

    private fun combine(previous: DeliveryStatus, current: DeliveryStatus) = when {
        previous == DeliveryStatus.UNKNOWN || current == DeliveryStatus.UNKNOWN -> DeliveryStatus.UNKNOWN
        previous == DeliveryStatus.REJECTED || current == DeliveryStatus.REJECTED -> DeliveryStatus.REJECTED
        else -> DeliveryStatus.NOT_SENT
    }

    private data class AttemptFailure(
        val kind: UploadFailureKind,
        val delivery: DeliveryStatus,
        val statusCode: Int? = null,
        val retryable: Boolean = false,
        val retryAfter: String? = null,
    ) {
        fun exception(attempts: Int, aggregate: DeliveryStatus, reason: RetryStopReason) =
            MnemosyneUploadException(kind, attempts, statusCode, aggregate, reason)
    }

    override fun close() { http.close() }

    companion object {
        const val REFERENCE_API_RELEASE = "2.3.0"
        private const val STORE_PATH = "/api/v1/cbom/"
        private val AMBIGUOUS_TRANSIENT_STATUSES = setOf(408, 500, 502, 503, 504)
    }
}
