package net.codesup.cbom.client

import java.io.IOException

data class UploadResult(
    val projectIdentifier: String,
    val statusCode: Int,
    val attempts: Int,
    val byteCount: Int,
    val sha256: String,
    /** An explicitly enabled retry followed an attempt whose storage outcome was unknown. */
    val earlierDeliveryUncertain: Boolean,
) {
    // The identifier is deliberately accessible to the caller but not included in generic log messages.
    override fun toString() = "UploadResult(statusCode=$statusCode, attempts=$attempts, byteCount=$byteCount, sha256=$sha256, earlierDeliveryUncertain=$earlierDeliveryUncertain)"
}

/** Storage outcome across all attempts, not simply whether an HTTP response was received. */
enum class DeliveryStatus { NOT_SENT, REJECTED, UNKNOWN }

enum class UploadFailureKind {
    FILE_UNREADABLE, FILE_TOO_LARGE, INVALID_CBOM, UNSUPPORTED_SPEC_VERSION, PROJECT_IDENTIFIER,
    AUTHENTICATION_CONFIGURATION, HTTP_STATUS, CONNECTION_FAILED, REQUEST_TIMEOUT,
    TLS_FAILURE, TRANSPORT_FAILURE, INTERRUPTED,
}

enum class RetryStopReason { NOT_RETRYABLE, ATTEMPTS_EXHAUSTED, RETRY_AFTER_EXCEEDS_LIMIT }

/**
 * Safe for build logs. Do not retain response bodies, HTTP requests, original exceptions
 * (which may contain secrets), or credential values.
 */
class MnemosyneUploadException(
    val kind: UploadFailureKind,
    val attempts: Int = 0,
    val statusCode: Int? = null,
    val delivery: DeliveryStatus = DeliveryStatus.NOT_SENT,
    val retryStopReason: RetryStopReason = RetryStopReason.NOT_RETRYABLE,
) : IOException(buildString {
    append("Mnemosyne upload failed: ").append(kind.name)
    if (statusCode != null) append(" (HTTP ").append(statusCode).append(')')
    append("; attempts=").append(attempts)
    append("; delivery=").append(delivery.name)
    append("; retry=").append(retryStopReason.name)
})
