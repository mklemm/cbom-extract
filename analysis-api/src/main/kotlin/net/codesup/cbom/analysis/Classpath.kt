package net.codesup.cbom.analysis

import kotlinx.serialization.Serializable
import java.nio.file.Path

/** Identity supplied by the build tool; never inferred from a JAR's name. */
@Serializable
data class ComponentIdentity(
    val group: String,
    val name: String,
    val version: String? = null,
    val purl: String? = null,
)

@Serializable
enum class ClasspathRole { APPLICATION, RUNTIME_DEPENDENCY, PROVIDED, UNSPECIFIED }

data class ClasspathEntry(
    val path: Path,
    val component: ComponentIdentity? = null,
    val role: ClasspathRole = ClasspathRole.UNSPECIFIED,
)

/** Ordered, already-resolved production classpath. No classloader or build tool is consulted. */
data class Classpath(
    val entries: List<ClasspathEntry>,
    val targetJavaRelease: Int = Runtime.version().feature(),
) {
    init {
        require(targetJavaRelease >= 8) { "Target Java release must be at least 8" }
    }

    companion object {
        fun of(paths: Iterable<Path>, targetJavaRelease: Int = Runtime.version().feature()) =
            Classpath(paths.map(::ClasspathEntry), targetJavaRelease)
    }
}
