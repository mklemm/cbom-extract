package net.codesup.cbom.client

import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.ObjectMapper
import com.github.packageurl.MalformedPackageURLException
import com.github.packageurl.PackageURL
import org.cyclonedx.Version
import org.cyclonedx.parsers.JsonParser
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat

/** Snapshot exactly the bytes to be validated and sent, including on all retries. */
internal class CbomPayload(val bytes: ByteArray, val projectIdentifier: String, val encodedIdentifier: String) {
    val sha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
}

internal class CbomPayloadReader(private val config: MnemosyneConfig) {
    private val mapper = ObjectMapper()
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
    private val allowedSpecVersions = config.allowedSpecVersions.toSet()

    fun read(file: Path, identifier: String?): CbomPayload {
        if (Thread.currentThread().isInterrupted) fail(UploadFailureKind.INTERRUPTED)
        val bytes = try {
            if (!Files.isRegularFile(file)) fail(UploadFailureKind.FILE_UNREADABLE)
            if (Files.size(file) > config.maxCbomBytes) fail(UploadFailureKind.FILE_TOO_LARGE)
            Files.newInputStream(file).use { it.readNBytes(config.maxCbomBytes + 1) }
        } catch (e: MnemosyneUploadException) {
            throw e
        } catch (_: IOException) {
            fail(if (Thread.currentThread().isInterrupted) UploadFailureKind.INTERRUPTED else UploadFailureKind.FILE_UNREADABLE)
        } catch (_: SecurityException) {
            fail(UploadFailureKind.FILE_UNREADABLE)
        }
        if (bytes.size > config.maxCbomBytes) fail(UploadFailureKind.FILE_TOO_LARGE)
        val document = try {
            // JSON transport is UTF-8. Reject malformed, non-UTF-8 input instead of silently
            // changing the artifact on the wire. Permit a UTF-8 BOM, preserving original bytes.
            val text = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString().removePrefix("\uFEFF")
            mapper.readTree(text)
        } catch (_: Exception) {
            fail(UploadFailureKind.INVALID_CBOM)
        }
        if (document == null || !document.isObject || document.path("bomFormat").asText() != "CycloneDX")
            fail(UploadFailureKind.INVALID_CBOM)
        val spec = document.path("specVersion").asText()
        if (spec !in allowedSpecVersions) fail(UploadFailureKind.UNSUPPORTED_SPEC_VERSION)
        val version = when (spec) {
            "1.6" -> Version.VERSION_16
            "1.7" -> Version.VERSION_17
            else -> fail(UploadFailureKind.UNSUPPORTED_SPEC_VERSION)
        }
        // Never expose schema messages because they may contain the document being validated.
        val valid = try { JsonParser().validate(document, version).isEmpty() } catch (_: Exception) { false }
        if (!valid) fail(UploadFailureKind.INVALID_CBOM)

        val project = identifier ?: run {
            val purl = document.at("/metadata/component/purl").takeIf { it.isTextual }?.asText()
                ?: fail(UploadFailureKind.PROJECT_IDENTIFIER)
            try {
                val parsed = PackageURL(purl)
                if (parsed.version.isNullOrBlank()) fail(UploadFailureKind.PROJECT_IDENTIFIER)
                parsed.canonicalize()
            } catch (_: MalformedPackageURLException) {
                fail(UploadFailureKind.PROJECT_IDENTIFIER)
            }
        }
        return CbomPayload(bytes, project, encodeProjectIdentifier(project))
    }

    private fun encodeProjectIdentifier(identifier: String): String {
        if (identifier.isBlank() || identifier == "." || identifier == ".." ||
            identifier.length > 4096 || identifier.any(Char::isISOControl)) fail(UploadFailureKind.PROJECT_IDENTIFIER)
        val encoded = try { Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(identifier)) }
            catch (_: CharacterCodingException) { fail(UploadFailureKind.PROJECT_IDENTIFIER) }
        if (encoded.remaining() > 4096) fail(UploadFailureKind.PROJECT_IDENTIFIER)
        // RFC 3986: encode the entire opaque identifier as ONE path segment, including
        // slash, percent, plus, query and fragment delimiters. Never form-encode a path.
        return buildString {
            while (encoded.hasRemaining()) {
                val octet = encoded.get().toInt() and 0xff
                val c = octet.toChar()
                if (c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c in "-._~") append(c)
                else {
                    append('%')
                    append(HEX[octet ushr 4])
                    append(HEX[octet and 0xf])
                }
            }
        }
    }

    private fun fail(kind: UploadFailureKind): Nothing = throw MnemosyneUploadException(kind)

    private companion object { const val HEX = "0123456789ABCDEF" }
}
