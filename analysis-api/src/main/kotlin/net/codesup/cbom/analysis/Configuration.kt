package net.codesup.cbom.analysis

import kotlinx.serialization.Serializable

/**
 * Explicit analysis-only inputs, not the scanner JVM's actual system properties.
 * These are candidate runtime values, not an assertion that the application cannot override them.
 * Values are deliberately not included in toString or any persistent cache identity.
 */
class ConfigurationInputs(val enabled: Boolean = false, systemProperties: Map<String, String> = emptyMap(),
                          resourceDirectories: List<ClasspathEntry> = emptyList()) {
    private val supplied = systemProperties.toMap()
    /** Resource-only output directories, e.g. Gradle's separate main resources output. */
    val resourceDirectories = resourceDirectories.toList()
    init {
        require(resourceDirectories.size <= 64 && supplied.size <= 1024 && supplied.all { (key, value) -> isConfigurationKey(key) && value.length <= 1024 }) {
            "Invalid or oversized analysis system-property configuration"
        }
    }

    val active: Boolean get() = enabled || supplied.isNotEmpty()
    fun systemProperty(key: String): String? = supplied[key]
    override fun toString() = "ConfigurationInputs(active=$active, systemProperties=<redacted>)"

    companion object { val DISABLED = ConfigurationInputs() }
}

/** Restrict exported property names to bounded symbolic identifiers, not arbitrary strings. */
fun isConfigurationKey(key: String): Boolean = key.matches(Regex("[A-Za-z0-9_.-]{1,128}"))

@Serializable
enum class ConfigurationSource { CLASSPATH_PROPERTIES, PROVIDED_SYSTEM_PROPERTY, SYSTEM_PROPERTY_DEFAULT, PROPERTIES_DEFAULT }

@Serializable
data class ConfigurationResourceLocation(
    val artifactKind: String,
    val location: String,
    val resourceEntry: String,
    val component: ComponentIdentity? = null,
    val role: ClasspathRole? = null,
)

/** Raw resource snapshot is scan-local and cannot be serialized as public evidence. */
class PropertiesResource(val location: ConfigurationResourceLocation, values: Map<String, String>) {
    private val values = values.toMap()
    fun value(key: String): String? = values[key]
    override fun toString() = "PropertiesResource(location=$location, values=<redacted>)"
}
