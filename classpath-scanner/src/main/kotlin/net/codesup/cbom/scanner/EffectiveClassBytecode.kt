package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.*

/** Shared, scan-local lookup for method names, constant fields and reached implementation bodies. */
internal class EffectiveClassBytecode(
    private val reader: ArtifactReader,
    private val index: PublicApiIndex,
    private val report: (ScanDiagnostic) -> Unit,
    override val configuration: ConfigurationInputs = ConfigurationInputs.DISABLED,
    private val properties: ClasspathProperties? = null,
) : ClassBytecodeLookup {
    private val cache = LinkedHashMap<String, ByteArray>(16, 0.75f, true)
    private var cachedBytes = 0L

    override fun findProperties(resourceName: String): PropertiesResource? =
        if (configuration.active) properties?.find(resourceName) else null

    override fun isClasspathClass(owner: String): Boolean = index.definition(owner)?.artifact != null

    override fun findClass(owner: String): ByteArray? {
        cache[owner]?.let { return it }
        val indexed = index.definition(owner) ?: return null
        val bytes = reader.read(indexed, report) ?: return null
        if (bytes.size <= MAX_CACHED_BYTES) {
            while (cache.isNotEmpty() && cachedBytes + bytes.size > MAX_CACHED_BYTES) {
                val oldest = cache.entries.iterator()
                cachedBytes -= oldest.next().value.size
                oldest.remove()
            }
            cache[owner] = bytes
            cachedBytes += bytes.size
        }
        return bytes
    }

    companion object {
        private const val MAX_CACHED_BYTES = 32 * 1024 * 1024L
    }
}
