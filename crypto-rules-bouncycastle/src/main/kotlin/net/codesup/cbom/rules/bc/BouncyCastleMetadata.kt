package net.codesup.cbom.rules.bc

import net.codesup.cbom.analysis.ArgumentKey
import net.codesup.cbom.analysis.MetadataAllowlist
import net.codesup.cbom.analysis.MetadataValue
import net.codesup.cbom.analysis.MethodSignature

/** Non-secret argument positions documented by the lightweight API. */
object BouncyCastleMetadata {
    private val keySizes = setOf(56, 112, 128, 168, 192, 224, 256, 384, 512, 521, 1024, 2048, 3072, 4096, 8192)
        .mapTo(mutableSetOf<MetadataValue>(), MetadataValue::Integer)

    val allowlist = MetadataAllowlist.of(buildMap {
        fun ints(owner: String, name: String, descriptor: String, index: Int, values: Set<Int>) {
            put(ArgumentKey(MethodSignature(owner, name, descriptor), index), values.mapTo(mutableSetOf(), MetadataValue::Integer))
        }
        put(ArgumentKey(MethodSignature("org/bouncycastle/crypto/KeyGenerationParameters", "<init>", "(Ljava/security/SecureRandom;I)V"), 1), keySizes)
        put(ArgumentKey(MethodSignature("org/bouncycastle/crypto/params/RSAKeyGenerationParameters", "<init>",
            "(Ljava/math/BigInteger;Ljava/security/SecureRandom;II)V"), 2), keySizes)
        ints("org/bouncycastle/crypto/params/RSAKeyGenerationParameters", "<init>", "(Ljava/math/BigInteger;Ljava/security/SecureRandom;II)V", 3, setOf(64, 80, 100, 112, 128, 256))
        for ((digest, lengths) in listOf("SHA3Digest" to setOf(224, 256, 384, 512), "SHA512tDigest" to setOf(224, 256), "SHAKEDigest" to setOf(128, 256))) {
            for (descriptor in listOf("(I)V", "(ILorg/bouncycastle/crypto/CryptoServicePurpose;)V"))
                ints("org/bouncycastle/crypto/digests/$digest", "<init>", descriptor, 0, lengths)
        }
        for (owner in BouncyCastleRulePack.cipherOwners + listOf("org/bouncycastle/crypto/Signer", "org/bouncycastle/crypto/signers/RSADigestSigner"))
            ints(owner, "init", "(ZLorg/bouncycastle/crypto/CipherParameters;)V", 0, setOf(0, 1))
        for (descriptor in listOf("(Lorg/bouncycastle/crypto/params/KeyParameter;I[B)V", "(Lorg/bouncycastle/crypto/params/KeyParameter;I[B[B)V"))
            ints("org/bouncycastle/crypto/params/AEADParameters", "<init>", descriptor, 1, setOf(32, 48, 64, 80, 96, 104, 112, 120, 128))
        ints("org/bouncycastle/crypto/PBEParametersGenerator", "init", "([B[BI)V", 2, setOf(1, 1000, 10000, 100000, 200000, 310000, 600000, 1000000))
        for (name in listOf("generateDerivedParameters", "generateDerivedMacParameters")) {
            put(ArgumentKey(MethodSignature("org/bouncycastle/crypto/generators/PKCS5S2ParametersGenerator", name, "(I)Lorg/bouncycastle/crypto/CipherParameters;"), 0), keySizes)
        }
        put(ArgumentKey(MethodSignature("org/bouncycastle/crypto/generators/PKCS5S2ParametersGenerator", "generateDerivedParameters", "(II)Lorg/bouncycastle/crypto/CipherParameters;"), 0), keySizes)
        put(ArgumentKey(MethodSignature("org/bouncycastle/crypto/generators/PKCS5S2ParametersGenerator", "generateDerivedParameters", "(II)Lorg/bouncycastle/crypto/CipherParameters;"), 1), keySizes)
    }, integerRanges = buildMap {
        fun range(owner: String, name: String, descriptor: String, index: Int, limits: IntRange) {
            put(ArgumentKey(MethodSignature(owner, name, descriptor), index), listOf(limits))
        }
        range("org/bouncycastle/crypto/KeyGenerationParameters", "<init>", "(Ljava/security/SecureRandom;I)V", 1, 0..65536)
        range("org/bouncycastle/crypto/params/RSAKeyGenerationParameters", "<init>", "(Ljava/math/BigInteger;Ljava/security/SecureRandom;II)V", 2, 0..65536)
        for (digest in listOf("SHA3Digest", "SHA512tDigest", "SHAKEDigest"))
            for (descriptor in listOf("(I)V", "(ILorg/bouncycastle/crypto/CryptoServicePurpose;)V"))
                range("org/bouncycastle/crypto/digests/$digest", "<init>", descriptor, 0, 0..4096)
        for (descriptor in listOf("(Lorg/bouncycastle/crypto/params/KeyParameter;I[B)V", "(Lorg/bouncycastle/crypto/params/KeyParameter;I[B[B)V"))
            range("org/bouncycastle/crypto/params/AEADParameters", "<init>", descriptor, 1, 0..4096)
        range("org/bouncycastle/crypto/PBEParametersGenerator", "init", "([B[BI)V", 2, 0..100_000_000)
    })
}
