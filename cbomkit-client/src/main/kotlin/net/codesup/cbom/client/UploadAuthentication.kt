package net.codesup.cbom.client

import java.util.Base64
import java.util.Locale

/**
 * Authentication is deployment-specific: CBOMkit 2.3.0 does not declare an upload
 * security scheme. Suppliers are evaluated only for an explicitly requested upload.
 */
sealed class UploadAuthentication {
    internal abstract fun headers(): Map<String, String>

    final override fun toString(): String = "UploadAuthentication(${javaClass.simpleName}, credentials=<redacted>)"

    object None : UploadAuthentication() {
        override fun headers() = emptyMap<String, String>()
    }

    class Bearer(private val token: () -> String) : UploadAuthentication() {
        constructor(token: String) : this({ token })

        override fun headers(): Map<String, String> {
            val value = token()
            require(value.matches(Regex("[A-Za-z0-9._~+/-]+=*"))) { "Invalid bearer credential" }
            return mapOf("Authorization" to "Bearer $value")
        }
    }

    class Basic(private val username: String, private val password: () -> String) : UploadAuthentication() {
        constructor(username: String, password: String) : this(username, { password })

        override fun headers(): Map<String, String> {
            val secret = password()
            require(username.isNotEmpty() && ':' !in username && secret.isNotEmpty() &&
                (username + secret).none(Char::isISOControl)) { "Invalid basic credential" }
            val encoded = Base64.getEncoder().encodeToString("$username:$secret".toByteArray(Charsets.UTF_8))
            return mapOf("Authorization" to "Basic $encoded")
        }
    }

    /** One or more credentials required by an API gateway or reverse proxy. */
    class Headers(values: Map<String, () -> String>) : UploadAuthentication() {
        private val sources = values.toMap()

        init {
            require(sources.isNotEmpty()) { "At least one authentication header is required" }
            require(sources.keys.map { it.lowercase(Locale.ROOT) }.distinct().size == sources.size &&
                sources.keys.all { name ->
                    name.matches(HEADER_NAME) && name.lowercase(Locale.ROOT) !in RESERVED_HEADERS
                }) { "Invalid or reserved authentication header name" }
        }

        override fun headers() = sources.mapValues { (_, supplier) ->
            supplier().also { value ->
                require(value.isNotBlank() && value.all { it.code in 32..126 }) { "Invalid authentication header value" }
            }
        }
    }

    companion object {
        private val HEADER_NAME = Regex("[!#\$%&'*+.^_`|~0-9A-Za-z-]+")
        private val RESERVED_HEADERS = setOf("host", "content-length", "transfer-encoding", "connection",
            "expect", "upgrade", "content-type", "accept", "proxy-authorization", "te", "trailer")
    }
}
