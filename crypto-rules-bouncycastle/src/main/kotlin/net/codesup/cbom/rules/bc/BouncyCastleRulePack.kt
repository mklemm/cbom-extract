package net.codesup.cbom.rules.bc

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*

object BouncyCastleRulePack : CryptoRulePack {
    private const val PREFIX = "org/bouncycastle/crypto/"
    private const val DOC = "https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/"
    override val info = RulePackInfo("bouncycastle-lightweight", "1.1.0", listOf(DOC, CanonicalAlgorithms.REGISTRY_REFERENCE, CanonicalAlgorithms.OID_REFERENCE),
        listOf("bcprov-jdk18on 1.87"))
    override val dependencies = listOf(CryptoDependencySelector("org.bouncycastle"))

    private val digestTypes = mapOf("MD2Digest" to "MD2", "MD4Digest" to "MD4", "MD5Digest" to "MD5", "SHA1Digest" to "SHA-1",
        "SHA224Digest" to "SHA-224", "SHA256Digest" to "SHA-256", "SHA384Digest" to "SHA-384", "SHA512Digest" to "SHA-512",
        "RIPEMD160Digest" to "RIPEMD160", "SM3Digest" to "SM3", "WhirlpoolDigest" to "Whirlpool")
    private val blockEngines = mapOf("AESEngine" to "AES", "AESLightEngine" to "AES", "AESFastEngine" to "AES", "DESEngine" to "DES",
        "DESedeEngine" to "3DES", "BlowfishEngine" to "Blowfish", "SM4Engine" to "SM4", "ARIAEngine" to "ARIA",
        "CamelliaEngine" to "CAMELLIA", "CamelliaLightEngine" to "CAMELLIA")
    private val wrapperModes = mapOf("GCMBlockCipher" to "GCM", "CBCBlockCipher" to "CBC")
    internal val cipherOwners = blockEngines.keys.map { "${PREFIX}engines/$it" } + wrapperModes.keys.map { "${PREFIX}modes/$it" } +
        listOf("${PREFIX}engines/RSAEngine", "${PREFIX}BlockCipher", "${PREFIX}AsymmetricBlockCipher", "${PREFIX}modes/AEADCipher", "${PREFIX}modes/AEADBlockCipher")
    override val metadata: MetadataAllowlist get() = BouncyCastleMetadata.allowlist

    override val rules: List<CryptoRule> = cryptoRules({ owner -> "$DOC$owner.html" }, ::standardReceiverEffect) {
        for ((type, name) in digestTypes) {
            val owner = "${PREFIX}digests/$type"
            val algorithm = CanonicalAlgorithms.hash(name)
            val constructors = mutableListOf("()V", "(L${PREFIX}CryptoServicePurpose;)V", "(L$owner;)V")
            if (type in setOf("MD5Digest", "SHA1Digest", "SHA224Digest", "SHA256Digest", "SHA384Digest", "SHA512Digest")) constructors += "([B)V"
            for (descriptor in constructors) rule(owner, "<init>", descriptor, ProcedureRole.FACTORY, CryptoService.DIGEST) { fixedAlgorithm(algorithm, owner) }
            if (type == "SHA256Digest") for (args in listOf("", "L${PREFIX}CryptoServicePurpose;", "L${PREFIX}Digest;", "[B"))
                rule(owner, "newInstance", "($args)L${PREFIX}SavableDigest;", ProcedureRole.FACTORY, CryptoService.DIGEST) { fixedAlgorithm(algorithm, owner) }
            rule(owner, "doFinal", "([BI)I", ProcedureRole.OPERATION, CryptoService.DIGEST) { fixedAlgorithm(algorithm, owner, functions = setOf(CryptoFunction.DIGEST)) }
            val updateOwner = when (type) {
                "SHA384Digest", "SHA512Digest" -> "${PREFIX}digests/LongDigest"
                "MD2Digest", "WhirlpoolDigest" -> owner
                else -> "${PREFIX}digests/GeneralDigest"
            }
            for (descriptor in listOf("(B)V", "([BII)V")) rule(updateOwner, "update", descriptor, ProcedureRole.OPERATION, CryptoService.DIGEST,
                invokedOwner = owner.takeIf { it != updateOwner }) { fixedAlgorithm(algorithm, owner, functions = setOf(CryptoFunction.DIGEST_UPDATE)) }
        }
        for ((type, variants) in listOf(
            "SHA3Digest" to listOf(224, 256, 384, 512).associateWith { "SHA3-$it" },
            "SHA512tDigest" to listOf(224, 256).associateWith { "SHA-512/$it" },
            "SHAKEDigest" to listOf(128, 256).associateWith { "SHAKE$it" },
        )) {
            val owner = "${PREFIX}digests/$type"
            val sizeRole = if (type == "SHAKEDigest") ParameterRole.SECURITY_STRENGTH else ParameterRole.DIGEST_SIZE
            for (descriptor in listOf("(I)V", "(IL${PREFIX}CryptoServicePurpose;)V")) rule(owner, "<init>", descriptor, ProcedureRole.FACTORY, CryptoService.DIGEST) { call ->
                val (algorithm, source) = call.algorithmFrom(0) { value -> (value as? MetadataValue.Integer)?.value?.let(variants::get)?.let(CanonicalAlgorithms::hash) }
                ProcedureNormalization(algorithm, source, listOf(call.parameter(0, sizeRole)))
            }
            // Encoded/copy construction and implicit defaults cannot be resolved by this phase.
            val other = listOf("([B)V", "(L$owner;)V") + if (type == "SHA512tDigest") emptyList() else listOf("()V", "(L${PREFIX}CryptoServicePurpose;)V")
            for (descriptor in other) rule(owner, "<init>", descriptor, ProcedureRole.FACTORY, CryptoService.DIGEST) {
                incomplete(owner)
            }
            operation(owner, "doFinal", listOf("([BI)I"), CryptoService.DIGEST, CryptoFunction.DIGEST)
        }
        for (owner in listOf("${PREFIX}Digest", "${PREFIX}digests/GeneralDigest", "${PREFIX}digests/LongDigest", "${PREFIX}digests/KeccakDigest"))
            operation(owner, "update", listOf("(B)V", "([BII)V"), CryptoService.DIGEST, CryptoFunction.DIGEST_UPDATE)
        operation("${PREFIX}Digest", "doFinal", listOf("([BI)I"), CryptoService.DIGEST, CryptoFunction.DIGEST)

        for ((type, name) in blockEngines) {
            val owner = "${PREFIX}engines/$type"
            val algorithm = CanonicalAlgorithms.blockCipher(name)
            rule(owner, "<init>", "()V", ProcedureRole.FACTORY, CryptoService.CIPHER) { fixedAlgorithm(algorithm, owner) }
            if (type == "AESEngine") rule(owner, "newInstance", "()L${PREFIX}MultiBlockCipher;", ProcedureRole.FACTORY, CryptoService.CIPHER) { fixedAlgorithm(algorithm, owner) }
            cipherConfig(owner, algorithm)
            rule(owner, "processBlock", "([BI[BI)I", ProcedureRole.OPERATION, CryptoService.CIPHER) { fixedAlgorithm(algorithm, owner, functions = setOf(CryptoFunction.CIPHER_PROCESS)) }
        }
        val rsa = "${PREFIX}engines/RSAEngine"
        val rsaAlgorithm = CryptoAlgorithm("RSA-NoPadding", "RSA", CryptoPrimitive.ASYMMETRIC_CIPHER, padding = "NoPadding")
        rule(rsa, "<init>", "()V", ProcedureRole.FACTORY, CryptoService.CIPHER) { fixedAlgorithm(rsaAlgorithm, rsa) }
        cipherConfig(rsa, rsaAlgorithm)
        rule(rsa, "processBlock", "([BII)[B", ProcedureRole.OPERATION, CryptoService.CIPHER) { fixedAlgorithm(rsaAlgorithm, rsa, functions = setOf(CryptoFunction.CIPHER_PROCESS)) }
        for ((type, mode) in wrapperModes) {
            val owner = "${PREFIX}modes/$type"
            val args = listOf("L${PREFIX}BlockCipher;") + if (type == "GCMBlockCipher") listOf("L${PREFIX}BlockCipher;L${PREFIX}modes/gcm/GCMMultiplier;") else emptyList()
            for (argumentTypes in args) {
                for ((name, descriptor) in listOf("<init>" to "($argumentTypes)V", "newInstance" to "($argumentTypes)L${PREFIX}modes/${mode}ModeCipher;"))
                    rule(owner, name, descriptor, ProcedureRole.FACTORY, CryptoService.CIPHER) { call ->
                        incomplete(owner, listOf(fixedParameter(ParameterRole.MODE, mode), call.parameter(0, ParameterRole.UNDERLYING_CIPHER)))
                    }
            }
            rule(owner, "init", "(ZL${PREFIX}CipherParameters;)V", ProcedureRole.CONFIGURATION, CryptoService.CIPHER) { call ->
                incomplete(owner, listOf(fixedParameter(ParameterRole.MODE, mode), call.direction("encrypt", "decrypt"), call.parameter(1, ParameterRole.PARAMETER_OBJECT)))
            }
            if (type == "GCMBlockCipher") operation(owner, "doFinal", listOf("([BI)I"), CryptoService.CIPHER, CryptoFunction.CIPHER_PROCESS)
            else operation(owner, "processBlock", listOf("([BI[BI)I"), CryptoService.CIPHER, CryptoFunction.CIPHER_PROCESS)
        }
        for (owner in listOf("${PREFIX}BlockCipher", "${PREFIX}AsymmetricBlockCipher", "${PREFIX}modes/AEADCipher", "${PREFIX}modes/AEADBlockCipher")) {
            cipherConfig(owner)
            if (owner == "${PREFIX}BlockCipher") operation(owner, "processBlock", listOf("([BI[BI)I"), CryptoService.CIPHER, CryptoFunction.CIPHER_PROCESS)
            else if (owner == "${PREFIX}AsymmetricBlockCipher") operation(owner, "processBlock", listOf("([BII)[B"), CryptoService.CIPHER, CryptoFunction.CIPHER_PROCESS)
            else operation(owner, "doFinal", listOf("([BI)I"), CryptoService.CIPHER, CryptoFunction.CIPHER_PROCESS)
        }

        val hmac = "${PREFIX}macs/HMac"
        val hmacAlgorithm = CanonicalAlgorithms.hmac()
        rule(hmac, "<init>", "(L${PREFIX}Digest;)V", ProcedureRole.FACTORY, CryptoService.MAC) { call ->
            fixedAlgorithm(hmacAlgorithm, hmac, listOf(call.parameter(0, ParameterRole.UNDERLYING_DIGEST)))
        }
        rule(hmac, "init", "(L${PREFIX}CipherParameters;)V", ProcedureRole.CONFIGURATION, CryptoService.MAC) { call ->
            fixedAlgorithm(hmacAlgorithm, hmac, listOf(call.parameter(0, ParameterRole.PARAMETER_OBJECT)))
        }
        rule(hmac, "doFinal", "([BI)I", ProcedureRole.OPERATION, CryptoService.MAC) { fixedAlgorithm(hmacAlgorithm, hmac, functions = setOf(CryptoFunction.MAC)) }
        for (descriptor in listOf("(B)V", "([BII)V")) rule(hmac, "update", descriptor, ProcedureRole.OPERATION, CryptoService.MAC) {
            fixedAlgorithm(hmacAlgorithm, hmac, functions = setOf(CryptoFunction.MAC_UPDATE))
        }
        operation("${PREFIX}Mac", "doFinal", listOf("([BI)I"), CryptoService.MAC, CryptoFunction.MAC)
        operation("${PREFIX}Mac", "update", listOf("(B)V", "([BII)V"), CryptoService.MAC, CryptoFunction.MAC_UPDATE)

        val rsaSigner = "${PREFIX}signers/RSADigestSigner"
        val rsaSignature = CryptoAlgorithm("RSA-PKCS1-1.5", "RSASSA-PKCS1", CryptoPrimitive.SIGNATURE, padding = "PKCS1-v1_5")
        for (descriptor in listOf("(L${PREFIX}Digest;)V", "(L${PREFIX}Digest;Lorg/bouncycastle/asn1/ASN1ObjectIdentifier;)V"))
            rule(rsaSigner, "<init>", descriptor, ProcedureRole.FACTORY, CryptoService.SIGNATURE) { call -> fixedAlgorithm(rsaSignature, rsaSigner, listOf(call.parameter(0, ParameterRole.UNDERLYING_DIGEST))) }
        for (owner in listOf(rsaSigner, "${PREFIX}Signer")) {
            val fixed = rsaSignature.takeIf { owner == rsaSigner }
            rule(owner, "init", "(ZL${PREFIX}CipherParameters;)V", ProcedureRole.CONFIGURATION, CryptoService.SIGNATURE) { call ->
                val parameters = listOf(call.direction("sign", "verify"), call.parameter(1, ParameterRole.PARAMETER_OBJECT))
                if (fixed != null) fixedAlgorithm(fixed, owner, parameters) else receiverProcedure(parameters)
            }
            for ((name, descriptor, function) in listOf(Triple("generateSignature", "()[B", CryptoFunction.SIGN), Triple("verifySignature", "([B)Z", CryptoFunction.VERIFY)))
                rule(owner, name, descriptor, ProcedureRole.OPERATION, CryptoService.SIGNATURE) {
                    if (fixed != null) fixedAlgorithm(fixed, owner, functions = setOf(function)) else receiverProcedure(functions = setOf(function))
                }
        }

        val rsaKey = CanonicalAlgorithms.keyGeneration("RSA")
        val rsaGenerator = "${PREFIX}generators/RSAKeyPairGenerator"
        rule(rsaGenerator, "<init>", "()V", ProcedureRole.FACTORY, CryptoService.KEY_PAIR_GENERATOR) { fixedAlgorithm(rsaKey, rsaGenerator) }
        rule(rsaGenerator, "init", "(L${PREFIX}KeyGenerationParameters;)V", ProcedureRole.CONFIGURATION, CryptoService.KEY_PAIR_GENERATOR) { call -> fixedAlgorithm(rsaKey, rsaGenerator, listOf(call.parameter(0, ParameterRole.PARAMETER_OBJECT))) }
        rule(rsaGenerator, "generateKeyPair", "()L${PREFIX}AsymmetricCipherKeyPair;", ProcedureRole.OPERATION, CryptoService.KEY_PAIR_GENERATOR) {
            fixedAlgorithm(rsaKey, rsaGenerator, functions = setOf(CryptoFunction.GENERATE_KEY_PAIR))
        }
        val rsaParams = "${PREFIX}params/RSAKeyGenerationParameters"
        rule(rsaParams, "<init>", "(Ljava/math/BigInteger;Ljava/security/SecureRandom;II)V", ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.PARAMETER_SPECIFICATION) { call ->
            fixedAlgorithm(rsaKey, rsaParams, listOf(call.parameter(2, ParameterRole.KEY_SIZE), call.parameter(3, ParameterRole.CERTAINTY)))
        }
        rule("${PREFIX}KeyGenerationParameters", "<init>", "(Ljava/security/SecureRandom;I)V", ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.PARAMETER_SPECIFICATION) { call ->
            specification(listOf(call.parameter(1, ParameterRole.KEY_SIZE)))
        }
        for (descriptor in listOf("(L${PREFIX}params/KeyParameter;I[B)V", "(L${PREFIX}params/KeyParameter;I[B[B)V"))
            rule("${PREFIX}params/AEADParameters", "<init>", descriptor, ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.PARAMETER_SPECIFICATION) { call ->
                specification(listOf(call.parameter(1, ParameterRole.TAG_SIZE)))
            }
        val pbkdf = "${PREFIX}generators/PKCS5S2ParametersGenerator"
        val pbkdfAlgorithm = CanonicalAlgorithms.pbkdf2()
        for (descriptor in listOf("()V", "(L${PREFIX}Digest;)V")) rule(pbkdf, "<init>", descriptor, ProcedureRole.FACTORY, CryptoService.KEY_DERIVATION) { call ->
            fixedAlgorithm(pbkdfAlgorithm, pbkdf, if (call.arguments.isEmpty()) emptyList() else listOf(call.parameter(0, ParameterRole.UNDERLYING_DIGEST)))
        }
        rule("${PREFIX}PBEParametersGenerator", "init", "([B[BI)V", ProcedureRole.CONFIGURATION, CryptoService.KEY_DERIVATION) { call ->
            receiverProcedure(listOf(call.parameter(2, ParameterRole.ITERATION_COUNT)))
        }
        for ((name, descriptor) in listOf("generateDerivedParameters" to "(I)L${PREFIX}CipherParameters;", "generateDerivedParameters" to "(II)L${PREFIX}CipherParameters;", "generateDerivedMacParameters" to "(I)L${PREFIX}CipherParameters;"))
            rule(pbkdf, name, descriptor, ProcedureRole.OPERATION, CryptoService.KEY_DERIVATION) { call ->
                fixedAlgorithm(pbkdfAlgorithm, pbkdf, listOf(call.parameter(0, ParameterRole.KEY_SIZE)) +
                    if (call.arguments.size == 2) listOf(call.parameter(1, ParameterRole("ivSize", ParameterUnit.BITS))) else emptyList(), setOf(CryptoFunction.DERIVE_KEY))
            }
    }

    private fun incomplete(owner: String, parameters: List<NormalizedParameter> = emptyList()) =
        ProcedureNormalization(AlgorithmEvidence.Unresolved(UnresolvedReason.INCOMPLETE_PARAMETERS), AlgorithmSource.ApiType(owner), parameters)

    private fun fixedParameter(role: ParameterRole, value: String) = NormalizedParameter(role, ArgumentEvidence.Known(MetadataValue.Text(value)))

    private fun Invocation.direction(positive: String, negative: String) = parameter(0, ParameterRole.OPERATION_MODE) { value ->
        when ((value as? MetadataValue.Integer)?.value) { 0 -> MetadataValue.Text(negative); 1 -> MetadataValue.Text(positive); else -> null }
    }

    private fun RuleBuilder.cipherConfig(owner: String, algorithm: CryptoAlgorithm? = null) {
        rule(owner, "init", "(ZL${PREFIX}CipherParameters;)V", ProcedureRole.CONFIGURATION, CryptoService.CIPHER) { call ->
            val parameters = listOf(call.direction("encrypt", "decrypt"), call.parameter(1, ParameterRole.PARAMETER_OBJECT))
            if (algorithm != null) fixedAlgorithm(algorithm, owner, parameters) else receiverProcedure(parameters)
        }
    }

    private fun RuleBuilder.operation(owner: String, name: String, descriptors: List<String>, service: CryptoService, function: CryptoFunction) {
        for (descriptor in descriptors) rule(owner, name, descriptor, ProcedureRole.OPERATION, service) { receiverProcedure(functions = setOf(function)) }
    }
}
