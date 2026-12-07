package net.codesup.cbom.analysis

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.HexFormat

/** Unambiguous, versioned SHA-256 framing for non-secret configuration and content identities. */
class AnalysisFingerprint(namespace: String) {
    private val digest = MessageDigest.getInstance("SHA-256")
    init { add(namespace) }

    fun add(value: String?): AnalysisFingerprint {
        val bytes = value?.toByteArray(Charsets.UTF_8)
        digest.update(ByteBuffer.allocate(4).putInt(bytes?.size ?: -1).array())
        if (bytes != null) digest.update(bytes)
        return this
    }
    fun add(value: Int) = add(value.toString())
    fun add(value: Long) = add(value.toString())
    fun add(value: Boolean) = add(value.toString())
    fun add(value: MethodSignature) = add(value.owner).add(value.name).add(value.descriptor)
    fun add(value: ComponentIdentity?) = add(value?.group).add(value?.name).add(value?.version).add(value?.purl)
    fun finish(): String = HexFormat.of().formatHex(digest.digest())
}
