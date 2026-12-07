package net.codesup.cbom.rules.bc

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*

/** FIPS 203/204/205 lightweight APIs in bcprov 1.87. Family and parameter-set evidence
 * are distinct: a signer or KEM engine does not determine the key's runtime parameter set. */
object BouncyCastlePqcRulePack : CryptoRulePack {
    private const val ROOT = "org/bouncycastle/crypto/"
    private const val DOC = "https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/"
    override val info = RulePackInfo("bouncycastle-pqc", "1.0.0", listOf(DOC,
        "https://csrc.nist.gov/pubs/fips/203/final", "https://csrc.nist.gov/pubs/fips/204/final", "https://csrc.nist.gov/pubs/fips/205/final"),
        listOf("bcprov-jdk18on 1.87"))
    override val dependencies = listOf(CryptoDependencySelector("org.bouncycastle", "bcprov-jdk18on"))

    private data class Family(val type: String, val name: String, val variants: Map<String, String>) {
        val parameterOwner get() = "${ROOT}params/${type}Parameters"
        val specOwner get() = "${ROOT}params/${type}KeyGenerationParameters"
        val specDescriptor get() = "(Ljava/security/SecureRandom;L$parameterOwner;)V"
        val fields get() = variants.mapKeys { (field, _) -> apiSymbol(parameterOwner, field) }
    }
    private val families = listOf(
        Family("MLKEM", "ML-KEM", listOf(512, 768, 1024).associate { "ml_kem_$it" to "ML-KEM-$it" }),
        Family("MLDSA", "ML-DSA", buildMap {
            for (size in listOf(44, 65, 87)) {
                put("ml_dsa_$size", "ML-DSA-$size")
                put("ml_dsa_${size}_with_sha512", CanonicalAlgorithms.pqcSignatures.getValue("ML-DSA-$size-WITH-SHA512").name)
            }
        }),
        Family("SLHDSA", "SLH-DSA", buildMap {
            for (digest in listOf("sha2", "shake")) for (bits in listOf(128, 192, 256)) for (variant in listOf("f", "s")) {
                put("${digest}_$bits$variant", "SLH-DSA-${digest.uppercase()}-$bits$variant")
                val prehash = if (digest == "sha2") if (bits == 128) "sha256" else "sha512" else if (bits == 128) "shake128" else "shake256"
                put("${digest}_$bits${variant}_with_$prehash", CanonicalAlgorithms.pqcSignatures.getValue(
                    "SLH-DSA-${digest.uppercase()}-$bits${variant.uppercase()}-WITH-${prehash.uppercase()}").name)
            }
        }),
    )
    override val metadata = metadataRules {
        for (family in families) symbols(MethodSignature(family.specOwner, "<init>", family.specDescriptor), 1, family.fields.keys)
        for (type in listOf("MLDSA", "SLHDSA", "HashMLDSA", "HashSLHDSA")) {
            integers(MethodSignature("${ROOT}signers/${type}Signer", "init", "(ZL${ROOT}CipherParameters;)V"), 0, listOf(0, 1))
        }
    }

    override val rules = cryptoRules({ "$DOC$it.html" }, ::standardReceiverEffect) {
        for (family in families) {
            val algorithm = CanonicalAlgorithms.keyGeneration(family.name)
            val generator = "${ROOT}generators/${family.type}KeyPairGenerator"
            rule(family.specOwner, "<init>", family.specDescriptor, ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.KEY_SPECIFICATION) { call ->
                val (evidence, source) = call.algorithmFrom(1) { (it as? MetadataValue.Symbol)?.field?.let(family.fields::get)?.let { name ->
                    CanonicalAlgorithms.keyGeneration(name, family.name, name)
                } }
                ProcedureNormalization(evidence, source, listOf(call.parameter(1, ParameterRole.PARAMETER_SET) { value ->
                    (value as? MetadataValue.Symbol)?.field?.let(family.fields::get)?.let(MetadataValue::Text)
                }))
            }
            rule(generator, "<init>", "()V", ProcedureRole.FACTORY, CryptoService.KEY_PAIR_GENERATOR) { fixedAlgorithm(algorithm, generator) }
            rule(generator, "init", "(L${ROOT}KeyGenerationParameters;)V", ProcedureRole.CONFIGURATION, CryptoService.KEY_PAIR_GENERATOR) { call ->
                fixedAlgorithm(algorithm, generator, listOf(call.parameter(0, ParameterRole.PARAMETER_OBJECT)))
            }
            rule(generator, "generateKeyPair", "()L${ROOT}AsymmetricCipherKeyPair;", ProcedureRole.OPERATION, CryptoService.KEY_PAIR_GENERATOR) {
                fixedAlgorithm(algorithm, generator, functions = setOf(CryptoFunction.GENERATE_KEY_PAIR))
            }
        }
        for (type in listOf("MLDSA", "SLHDSA", "HashMLDSA", "HashSLHDSA")) {
            val owner = "${ROOT}signers/${type}Signer"
            val family = if (type.endsWith("MLDSA")) "ML-DSA" else "SLH-DSA"
            val name = if (type.startsWith("Hash")) "Hash$family" else family
            val algorithm = CryptoAlgorithm(name, family, CryptoPrimitive.SIGNATURE)
            rule(owner, "<init>", "()V", ProcedureRole.FACTORY, CryptoService.SIGNATURE) { fixedAlgorithm(algorithm, owner) }
            rule(owner, "init", "(ZL${ROOT}CipherParameters;)V", ProcedureRole.CONFIGURATION, CryptoService.SIGNATURE) { call ->
                fixedAlgorithm(algorithm, owner, listOf(call.parameter(0, ParameterRole.OPERATION_MODE) {
                    when ((it as? MetadataValue.Integer)?.value) { 0 -> MetadataValue.Text("verify"); 1 -> MetadataValue.Text("sign"); else -> null }
                }))
            }
            val messageSigner = type == "SLHDSA"
            rule(owner, "generateSignature", if (messageSigner) "([B)[B" else "()[B", ProcedureRole.OPERATION, CryptoService.SIGNATURE) {
                fixedAlgorithm(algorithm, owner, functions = setOf(CryptoFunction.SIGN))
            }
            rule(owner, "verifySignature", if (messageSigner) "([B[B)Z" else "([B)Z", ProcedureRole.OPERATION, CryptoService.SIGNATURE) {
                fixedAlgorithm(algorithm, owner, functions = setOf(CryptoFunction.VERIFY))
            }
        }
        val kem = CanonicalAlgorithms.pqc("ML-KEM", "ML-KEM", CryptoPrimitive.KEY_ENCAPSULATION)
        val encapsulator = "${ROOT}kems/MLKEMGenerator"
        val decapsulator = "${ROOT}kems/MLKEMExtractor"
        rule(encapsulator, "<init>", "(Ljava/security/SecureRandom;)V", ProcedureRole.FACTORY, CryptoService.KEY_ENCAPSULATION) { fixedAlgorithm(kem, encapsulator) }
        rule(decapsulator, "<init>", "(L${ROOT}params/MLKEMPrivateKeyParameters;)V", ProcedureRole.FACTORY, CryptoService.KEY_ENCAPSULATION) { fixedAlgorithm(kem, decapsulator) }
        rule(encapsulator, "generateEncapsulated", "(L${ROOT}params/AsymmetricKeyParameter;)L${ROOT}SecretWithEncapsulation;", ProcedureRole.OPERATION, CryptoService.KEY_ENCAPSULATION) {
            fixedAlgorithm(kem, encapsulator, functions = setOf(CryptoFunction.ENCAPSULATE))
        }
        rule(decapsulator, "extractSecret", "([B)[B", ProcedureRole.OPERATION, CryptoService.KEY_ENCAPSULATION) {
            fixedAlgorithm(kem, decapsulator, functions = setOf(CryptoFunction.DECAPSULATE))
        }
    }
}
