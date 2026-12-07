package net.codesup.cbom.bytecode

import net.codesup.cbom.analysis.*
import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.tree.MethodInsnNode

internal const val PROPERTIES = "java/util/Properties"

internal fun MethodInsnNode.isPropertyRead() = opcode == INVOKEVIRTUAL && owner == PROPERTIES && name == "getProperty" &&
    desc in setOf("(Ljava/lang/String;)Ljava/lang/String;", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;")

internal fun MethodInsnNode.isSystemPropertyRead() = opcode == INVOKESTATIC && owner == "java/lang/System" && name == "getProperty" &&
    desc in setOf("(Ljava/lang/String;)Ljava/lang/String;", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;")

internal fun MethodInsnNode.isResourceStream() = desc == "(Ljava/lang/String;)Ljava/io/InputStream;" &&
    ((opcode == INVOKEVIRTUAL && owner in setOf("java/lang/Class", "java/lang/ClassLoader") && name == "getResourceAsStream") ||
        (opcode == INVOKESTATIC && owner == "java/lang/ClassLoader" && name == "getSystemResourceAsStream"))

internal fun MethodInsnNode.isClasspathLoader() = opcode == INVOKEVIRTUAL && owner == "java/lang/Class" &&
    name == "getClassLoader" && desc == "()Ljava/lang/ClassLoader;"

internal fun PropagatedValue?.provenString(): String? =
    this?.takeUnless { it.configurationDependent }?.constants?.singleOrNull().let { (it as? Constant.StringValue)?.value }

internal class ConfigurationReadCandidate(val value: Constant.StringValue, val key: String, val source: ConfigurationSource,
                                          val resource: ConfigurationResourceLocation? = null)

/** Only explicit input or a proven literal default; never inspect actual JVM properties. */
internal fun configurationRead(call: MethodInsnNode, values: List<PropagatedValue>, lookup: ClassBytecodeLookup,
                               propertiesRead: String?): ConfigurationReadCandidate? {
    if (!lookup.configuration.active) return null
    if (call.isSystemPropertyRead()) {
        val key = values.firstOrNull().provenString()?.takeIf(::isConfigurationKey) ?: return null
        val supplied = lookup.configuration.systemProperty(key)
        val candidate = Constant.string(supplied ?: values.getOrNull(1).provenString() ?: return null) ?: return null
        return ConfigurationReadCandidate(candidate, key,
            if (supplied == null) ConfigurationSource.SYSTEM_PROPERTY_DEFAULT else ConfigurationSource.PROVIDED_SYSTEM_PROPERTY)
    }
    if (call.isPropertyRead() && propertiesRead != null) {
        val key = values.getOrNull(1).provenString()?.takeIf(::isConfigurationKey) ?: return null
        val resource = lookup.findProperties(propertiesRead) ?: return null
        val loaded = resource.value(key)
        val candidate = Constant.string(loaded ?: values.getOrNull(2).provenString() ?: return null) ?: return null
        return ConfigurationReadCandidate(candidate, key,
            if (loaded == null) ConfigurationSource.PROPERTIES_DEFAULT else ConfigurationSource.CLASSPATH_PROPERTIES,
            resource.location)
    }
    return null
}
