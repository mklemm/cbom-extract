package net.codesup.cbom.rules.jca

import net.codesup.cbom.analysis.ArgumentKey
import net.codesup.cbom.analysis.MetadataAllowlist
import net.codesup.cbom.analysis.MetadataValue
import net.codesup.cbom.analysis.MethodSignature
import net.codesup.cbom.rules.CanonicalAlgorithms

/** Approved metadata and semantic labels, not a complete cryptographic normalization ruleset. */
object JcaMetadata {
    private val cipherModeDescriptors = listOf("(ILjava/security/Key;)V", "(ILjava/security/Key;Ljava/security/SecureRandom;)V",
        "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
        "(ILjava/security/Key;Ljava/security/AlgorithmParameters;)V",
        "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;Ljava/security/SecureRandom;)V",
        "(ILjava/security/Key;Ljava/security/AlgorithmParameters;Ljava/security/SecureRandom;)V",
        "(ILjava/security/cert/Certificate;)V", "(ILjava/security/cert/Certificate;Ljava/security/SecureRandom;)V")
    private val cipherModeLabels = cipherModeDescriptors.associate { descriptor ->
        ArgumentKey(MethodSignature("javax/crypto/Cipher", "init", descriptor), 0) to mapOf<MetadataValue, String>(
            MetadataValue.Integer(1) to "Cipher.ENCRYPT_MODE",
            MetadataValue.Integer(2) to "Cipher.DECRYPT_MODE",
            MetadataValue.Integer(3) to "Cipher.WRAP_MODE",
            MetadataValue.Integer(4) to "Cipher.UNWRAP_MODE",
        )
    }
    val allowlist: MetadataAllowlist = run {
        val values = linkedMapOf<ArgumentKey, Set<MetadataValue>>()
        val insensitive = mutableSetOf<ArgumentKey>()
        val integerRanges = linkedMapOf<ArgumentKey, List<IntRange>>()
        fun text(owner: String, method: String, descriptor: String, index: Int, tokens: Set<String>, ignoreCase: Boolean = true) {
            val key = ArgumentKey(MethodSignature(owner, method, descriptor), index)
            values[key] = tokens.mapTo(mutableSetOf(), MetadataValue::Text)
            if (ignoreCase) insensitive += key
        }
        fun ints(owner: String, method: String, descriptor: String, index: Int, tokens: Set<Int>) {
            values[ArgumentKey(MethodSignature(owner, method, descriptor), index)] = tokens.mapTo(mutableSetOf(), MetadataValue::Integer)
        }
        val providers = setOf("BC", "BCFIPS", "SUN", "SunJCE", "SunRsaSign", "SunEC", "SunJSSE", "SunPKCS11")
        fun factory(owner: String, algorithms: Set<String>) {
            val result = "L$owner;"
            text(owner, "getInstance", "(Ljava/lang/String;)$result", 0, algorithms)
            text(owner, "getInstance", "(Ljava/lang/String;Ljava/lang/String;)$result", 0, algorithms)
            text(owner, "getInstance", "(Ljava/lang/String;Ljava/lang/String;)$result", 1, providers, ignoreCase = false)
            text(owner, "getInstance", "(Ljava/lang/String;Ljava/security/Provider;)$result", 0, algorithms)
        }
        JcaAlgorithms.factories.forEach { (owner, service) -> factory(owner, service.algorithms.identifiers) }
        val keyAlgorithms = JcaAlgorithms.keyTypes.identifiers
        factory("java/security/AlgorithmParameters", keyAlgorithms + setOf("GCM", "OAEP", "RSASSA-PSS"))
        factory("java/security/AlgorithmParameterGenerator", keyAlgorithms)
        factory("java/security/cert/CertificateFactory", setOf("X.509", "X509"))
        factory("java/security/KeyStore", setOf("PKCS12", "JKS", "JCEKS", "BCFKS"))
        val keySizes = setOf(56, 112, 128, 168, 192, 224, 256, 384, 512, 521, 1024, 2048, 3072, 4096, 8192)
        for ((owner, name) in listOf("java/security/KeyPairGenerator" to "initialize", "javax/crypto/KeyGenerator" to "init",
            "java/security/AlgorithmParameterGenerator" to "init")) {
            ints(owner, name, "(I)V", 0, keySizes)
            ints(owner, name, "(ILjava/security/SecureRandom;)V", 0, keySizes)
            for (descriptor in listOf("(I)V", "(ILjava/security/SecureRandom;)V"))
                integerRanges[ArgumentKey(MethodSignature(owner, name, descriptor), 0)] = listOf(0..65536)
        }
        for (descriptor in listOf("(Ljava/security/spec/AlgorithmParameterSpec;)V", "(Ljava/security/spec/AlgorithmParameterSpec;Ljava/security/SecureRandom;)V")) {
            values[ArgumentKey(MethodSignature("java/security/KeyPairGenerator", "initialize", descriptor), 0)] =
                JcaAlgorithms.pqcParameterSymbols.keys.mapTo(mutableSetOf(), MetadataValue::Symbol)
        }
        for (descriptor in cipherModeDescriptors) ints("javax/crypto/Cipher", "init", descriptor, 0, setOf(1, 2, 3, 4))
        text("javax/crypto/spec/SecretKeySpec", "<init>", "([BLjava/lang/String;)V", 1, keyAlgorithms + JcaAlgorithms.macs.identifiers)
        text("javax/crypto/spec/SecretKeySpec", "<init>", "([BIILjava/lang/String;)V", 3, keyAlgorithms + JcaAlgorithms.macs.identifiers)
        text("java/security/spec/ECGenParameterSpec", "<init>", "(Ljava/lang/String;)V", 0, CanonicalAlgorithms.curveAliases.keys)
        text("java/security/spec/NamedParameterSpec", "<init>", "(Ljava/lang/String;)V", 0, keyAlgorithms + CanonicalAlgorithms.curveAliases.keys)
        ints("javax/crypto/spec/GCMParameterSpec", "<init>", "(I[B)V", 0, setOf(96, 104, 112, 120, 128))
        ints("javax/crypto/spec/GCMParameterSpec", "<init>", "(I[BII)V", 0, setOf(96, 104, 112, 120, 128))
        val pss = "(Ljava/lang/String;Ljava/lang/String;Ljava/security/spec/AlgorithmParameterSpec;II)V"
        text("java/security/spec/PSSParameterSpec", "<init>", pss, 0, JcaAlgorithms.digests.identifiers)
        text("java/security/spec/PSSParameterSpec", "<init>", pss, 1, setOf("MGF1"))
        ints("java/security/spec/PSSParameterSpec", "<init>", pss, 3, setOf(0, 20, 28, 32, 48, 64))
        ints("java/security/spec/PSSParameterSpec", "<init>", pss, 4, setOf(1))
        ints("java/security/spec/PSSParameterSpec", "<init>", "(I)V", 0, setOf(0, 20, 28, 32, 48, 64))
        for (descriptor in listOf("(I[B)V", "(I[BII)V"))
            integerRanges[ArgumentKey(MethodSignature("javax/crypto/spec/GCMParameterSpec", "<init>", descriptor), 0)] = listOf(0..4096)
        MetadataAllowlist.of(values, cipherModeLabels, insensitive, integerRanges)
    }
}
