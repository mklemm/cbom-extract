package net.codesup.cbom.rules.jca

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*

object JcaRulePack : CryptoRulePack {
    private const val STANDARD_NAMES = "https://docs.oracle.com/en/java/javase/25/docs/specs/security/standard-names.html"
    override val info = RulePackInfo("jdk-jca-jce", "1.2.0", listOf(STANDARD_NAMES,
        "https://docs.oracle.com/en/java/javase/25/security/oracle-providers.html",
        CanonicalAlgorithms.REGISTRY_REFERENCE, CanonicalAlgorithms.OID_REFERENCE,
        "https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/"),
        listOf("JDK 25; older public signatures also covered", "bcprov-jdk18on 1.87 PQC provider identifiers"))
    override val metadata = JcaMetadata.allowlist
    override val rules: List<CryptoRule> = cryptoRules({ owner -> "https://docs.oracle.com/en/java/javase/25/docs/api/java.base/${owner.replace('$', '.')}.html" }, ::standardReceiverEffect) {
        for ((owner, service) in JcaAlgorithms.factories) {
            for (descriptor in factoryDescriptors(owner)) rule(owner, "getInstance", descriptor, ProcedureRole.FACTORY, service.kind) { call ->
                val (algorithm, source) = call.algorithmFrom(0) { value -> (value as? MetadataValue.Text)?.let { service.algorithms[it.value] } }
                val parameters = buildList {
                    add(call.parameter(0, service.role))
                    if (call.arguments.size > 1) add(call.parameter(1, ParameterRole.PROVIDER))
                    if (service.kind == CryptoService.CIPHER) {
                        add(call.parameter(0, ParameterRole.MODE) { value -> (value as? MetadataValue.Text)?.let { service.algorithms[it.value]?.mode }?.let(MetadataValue::Text) })
                        add(call.parameter(0, ParameterRole.PADDING) { value -> (value as? MetadataValue.Text)?.let { service.algorithms[it.value]?.padding }?.let(MetadataValue::Text) })
                        add(call.parameter(0, ParameterRole.KEY_SIZE) { value -> (value as? MetadataValue.Text)?.let { service.algorithms[it.value]?.keySizeBits }?.let(MetadataValue::Integer) })
                    }
                }
                ProcedureNormalization(algorithm, source, parameters)
            }
        }

        for ((owner, service, parameter) in listOf(
            Triple("java/security/AlgorithmParameters", CryptoService.ALGORITHM_PARAMETERS, ParameterRole.ALGORITHM),
            Triple("java/security/AlgorithmParameterGenerator", CryptoService.ALGORITHM_PARAMETERS, ParameterRole.ALGORITHM),
            Triple("java/security/cert/CertificateFactory", CryptoService.CERTIFICATE_FACTORY, ParameterRole.CERTIFICATE_TYPE),
            Triple("java/security/KeyStore", CryptoService.KEY_STORE, ParameterRole.KEY_STORE_TYPE),
        )) for (descriptor in factoryDescriptors(owner)) rule(owner, "getInstance", descriptor, ProcedureRole.FACTORY, service) { call ->
            specification(listOf(call.parameter(0, parameter)) + if (call.arguments.size > 1) listOf(call.parameter(1, ParameterRole.PROVIDER)) else emptyList())
        }

        val digest = "java/security/MessageDigest"
        operation(digest, "digest", listOf("()[B", "([B)[B", "([BII)I"), CryptoService.DIGEST, CryptoFunction.DIGEST)
        operation(digest, "update", listOf("(B)V", "([B)V", "([BII)V", "(Ljava/nio/ByteBuffer;)V"), CryptoService.DIGEST, CryptoFunction.DIGEST_UPDATE)

        val cipher = "javax/crypto/Cipher"
        for (keyType in listOf("Ljava/security/Key;", "Ljava/security/cert/Certificate;")) {
            val configurations = if (keyType == "Ljava/security/Key;") listOf("", "Ljava/security/spec/AlgorithmParameterSpec;", "Ljava/security/AlgorithmParameters;") else listOf("")
            for (configuration in configurations) for (random in listOf("", "Ljava/security/SecureRandom;")) {
                val descriptor = "(I$keyType$configuration$random)V"
                rule(cipher, "init", descriptor, ProcedureRole.CONFIGURATION, CryptoService.CIPHER) { call ->
                    receiverProcedure(buildList {
                        add(call.parameter(0, ParameterRole.OPERATION_MODE) { value ->
                            (value as? MetadataValue.Integer)?.value?.let { mode ->
                                mapOf(1 to "encrypt", 2 to "decrypt", 3 to "wrap", 4 to "unwrap")[mode]?.let(MetadataValue::Text)
                            }
                        })
                        if (configuration.isNotEmpty()) add(call.parameter(2, ParameterRole.PARAMETER_OBJECT))
                    })
                }
            }
        }
        operation(cipher, "doFinal", listOf("()[B", "([B)[B", "([BI)I", "([BII)[B", "([BII[B)I", "([BII[BI)I", "(Ljava/nio/ByteBuffer;Ljava/nio/ByteBuffer;)I"),
            CryptoService.CIPHER, CryptoFunction.CIPHER_PROCESS)
        operation(cipher, "update", listOf("([B)[B", "([BII)[B", "([BII[B)I", "([BII[BI)I", "(Ljava/nio/ByteBuffer;Ljava/nio/ByteBuffer;)I"),
            CryptoService.CIPHER, CryptoFunction.CIPHER_UPDATE)
        operation(cipher, "updateAAD", listOf("([B)V", "([BII)V", "(Ljava/nio/ByteBuffer;)V"), CryptoService.CIPHER, CryptoFunction.CIPHER_UPDATE)
        operation(cipher, "wrap", listOf("(Ljava/security/Key;)[B"), CryptoService.CIPHER, CryptoFunction.WRAP_KEY)
        operation(cipher, "unwrap", listOf("([BLjava/lang/String;I)Ljava/security/Key;"), CryptoService.CIPHER, CryptoFunction.UNWRAP_KEY)

        val signature = "java/security/Signature"
        for ((name, intent, descriptors) in listOf(
            Triple("initSign", "sign", listOf("(Ljava/security/PrivateKey;)V", "(Ljava/security/PrivateKey;Ljava/security/SecureRandom;)V")),
            Triple("initVerify", "verify", listOf("(Ljava/security/PublicKey;)V", "(Ljava/security/cert/Certificate;)V")),
        )) for (descriptor in descriptors) rule(signature, name, descriptor, ProcedureRole.CONFIGURATION, CryptoService.SIGNATURE) {
            receiverProcedure(listOf(NormalizedParameter(ParameterRole.OPERATION_MODE, ArgumentEvidence.Known(MetadataValue.Text(intent)))))
        }
        configuration(signature, "setParameter", listOf("(Ljava/security/spec/AlgorithmParameterSpec;)V"), CryptoService.SIGNATURE, ParameterRole.PARAMETER_OBJECT)
        operation(signature, "sign", listOf("()[B", "([BII)I"), CryptoService.SIGNATURE, CryptoFunction.SIGN)
        operation(signature, "verify", listOf("([B)Z", "([BII)Z"), CryptoService.SIGNATURE, CryptoFunction.VERIFY)
        operation(signature, "update", listOf("(B)V", "([B)V", "([BII)V", "(Ljava/nio/ByteBuffer;)V"), CryptoService.SIGNATURE, CryptoFunction.SIGNATURE_UPDATE)

        val mac = "javax/crypto/Mac"
        configuration(mac, "init", listOf("(Ljava/security/Key;)V"), CryptoService.MAC)
        configuration(mac, "init", listOf("(Ljava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V"), CryptoService.MAC, ParameterRole.PARAMETER_OBJECT, 1)
        operation(mac, "update", listOf("(B)V", "([B)V", "([BII)V", "(Ljava/nio/ByteBuffer;)V"), CryptoService.MAC, CryptoFunction.MAC_UPDATE)
        operation(mac, "doFinal", listOf("()[B", "([B)[B", "([BI)V"), CryptoService.MAC, CryptoFunction.MAC)

        for ((owner, name, service) in listOf(
            Triple("java/security/KeyPairGenerator", "initialize", CryptoService.KEY_PAIR_GENERATOR),
            Triple("javax/crypto/KeyGenerator", "init", CryptoService.KEY_GENERATOR),
            Triple("java/security/AlgorithmParameterGenerator", "init", CryptoService.ALGORITHM_PARAMETERS),
        )) {
            configuration(owner, name, listOf("(I)V", "(ILjava/security/SecureRandom;)V"), service, ParameterRole.KEY_SIZE)
            configuration(owner, name, listOf("(Ljava/security/spec/AlgorithmParameterSpec;)V", "(Ljava/security/spec/AlgorithmParameterSpec;Ljava/security/SecureRandom;)V"), service, ParameterRole.PARAMETER_OBJECT)
        }
        configuration("javax/crypto/KeyGenerator", "init", listOf("(Ljava/security/SecureRandom;)V"), CryptoService.KEY_GENERATOR)
        operation("java/security/KeyPairGenerator", "generateKeyPair", listOf("()Ljava/security/KeyPair;"), CryptoService.KEY_PAIR_GENERATOR, CryptoFunction.GENERATE_KEY_PAIR)
        operation("java/security/KeyPairGenerator", "genKeyPair", listOf("()Ljava/security/KeyPair;"), CryptoService.KEY_PAIR_GENERATOR, CryptoFunction.GENERATE_KEY_PAIR)
        operation("javax/crypto/KeyGenerator", "generateKey", listOf("()Ljavax/crypto/SecretKey;"), CryptoService.KEY_GENERATOR, CryptoFunction.GENERATE_KEY)
        operation("java/security/KeyFactory", "generatePublic", listOf("(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;"), CryptoService.KEY_FACTORY, CryptoFunction.KEY_IMPORT)
        operation("java/security/KeyFactory", "generatePrivate", listOf("(Ljava/security/spec/KeySpec;)Ljava/security/PrivateKey;"), CryptoService.KEY_FACTORY, CryptoFunction.KEY_IMPORT)
        operation("javax/crypto/SecretKeyFactory", "generateSecret", listOf("(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;"), CryptoService.KEY_DERIVATION, CryptoFunction.GENERATE_KEY)

        val agreement = "javax/crypto/KeyAgreement"
        configuration(agreement, "init", listOf("(Ljava/security/Key;)V", "(Ljava/security/Key;Ljava/security/SecureRandom;)V"), CryptoService.KEY_AGREEMENT)
        configuration(agreement, "init", listOf("(Ljava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", "(Ljava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;Ljava/security/SecureRandom;)V"), CryptoService.KEY_AGREEMENT, ParameterRole.PARAMETER_OBJECT, 1)
        operation(agreement, "generateSecret", listOf("()[B", "([BI)I", "(Ljava/lang/String;)Ljavax/crypto/SecretKey;"), CryptoService.KEY_AGREEMENT, CryptoFunction.AGREE_KEY)
        operation("javax/crypto/KEM\$Encapsulator", "encapsulate", listOf("()Ljavax/crypto/KEM\$Encapsulated;", "(IILjava/lang/String;)Ljavax/crypto/KEM\$Encapsulated;"),
            CryptoService.KEY_ENCAPSULATION, CryptoFunction.ENCAPSULATE)
        operation("javax/crypto/KEM\$Decapsulator", "decapsulate", listOf("([B)Ljavax/crypto/SecretKey;", "([BIILjava/lang/String;)Ljavax/crypto/SecretKey;"),
            CryptoService.KEY_ENCAPSULATION, CryptoFunction.DECAPSULATE)

        val random = "java/security/SecureRandom"
        for ((name, descriptor) in listOf("<init>" to "()V", "<init>" to "([B)V", "getInstanceStrong" to "()Ljava/security/SecureRandom;"))
            rule(random, name, descriptor, ProcedureRole.FACTORY, CryptoService.RANDOM) {
                ProcedureNormalization(AlgorithmEvidence.Unresolved(UnresolvedReason.INCOMPLETE_PARAMETERS), AlgorithmSource.ApiType(random))
            }
        operation(random, "nextBytes", listOf("([B)V", "([BLjava/security/SecureRandomParameters;)V"), CryptoService.RANDOM, CryptoFunction.RANDOM_GENERATION)
        operation(random, "generateSeed", listOf("(I)[B"), CryptoService.RANDOM, CryptoFunction.RANDOM_GENERATION)

        for ((descriptor, argumentIndex) in listOf("([BLjava/lang/String;)V" to 1, "([BIILjava/lang/String;)V" to 3))
            rule("javax/crypto/spec/SecretKeySpec", "<init>", descriptor, ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.KEY_SPECIFICATION) { call ->
                val (algorithm, source) = call.algorithmFrom(argumentIndex) { value -> (value as? MetadataValue.Text)?.let {
                    JcaAlgorithms.keyTypes[it.value] ?: JcaAlgorithms.macs[it.value]?.let { macAlgorithm -> CanonicalAlgorithms.keyType(macAlgorithm.name, macAlgorithm.family) }
                } }
                ProcedureNormalization(algorithm, source, listOf(call.parameter(argumentIndex, ParameterRole.ALGORITHM)))
            }
        rule("java/security/spec/ECGenParameterSpec", "<init>", "(Ljava/lang/String;)V", ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.PARAMETER_SPECIFICATION) { call ->
            specification(listOf(call.parameter(0, ParameterRole.CURVE) { value -> (value as? MetadataValue.Text)?.let { CanonicalAlgorithms.curve(it.value) }?.let(MetadataValue::Text) }))
        }
        rule("java/security/spec/NamedParameterSpec", "<init>", "(Ljava/lang/String;)V", ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.PARAMETER_SPECIFICATION) { call ->
            specification(listOf(call.parameter(0, ParameterRole.PARAMETER_SET)))
        }
        for (descriptor in listOf("(I[B)V", "(I[BII)V")) rule("javax/crypto/spec/GCMParameterSpec", "<init>", descriptor,
            ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.PARAMETER_SPECIFICATION) { call ->
            specification(listOf(NormalizedParameter(ParameterRole.MODE, ArgumentEvidence.Known(MetadataValue.Text("GCM"))), call.parameter(0, ParameterRole.TAG_SIZE)))
        }
        rule("java/security/spec/PSSParameterSpec", "<init>", "(I)V", ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.PARAMETER_SPECIFICATION) { call ->
            specification(listOf(call.parameter(0, ParameterRole.SALT_LENGTH)))
        }
        rule("java/security/spec/PSSParameterSpec", "<init>", "(Ljava/lang/String;Ljava/lang/String;Ljava/security/spec/AlgorithmParameterSpec;II)V",
            ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.PARAMETER_SPECIFICATION) { call -> specification(listOf(
                call.parameter(0, ParameterRole.ALGORITHM) { value -> (value as? MetadataValue.Text)?.let { JcaAlgorithms.digests[it.value]?.name }?.let(MetadataValue::Text) },
                call.parameter(1, ParameterRole("maskGenerationAlgorithm")), call.parameter(2, ParameterRole.PARAMETER_OBJECT),
                call.parameter(3, ParameterRole.SALT_LENGTH), call.parameter(4, ParameterRole("trailerField")),
            )) }
    }

    private fun factoryDescriptors(owner: String) = listOf("(Ljava/lang/String;)L$owner;", "(Ljava/lang/String;Ljava/lang/String;)L$owner;",
        "(Ljava/lang/String;Ljava/security/Provider;)L$owner;")

    private fun RuleBuilder.operation(owner: String, name: String, descriptors: List<String>, service: CryptoService, function: CryptoFunction) {
        for (descriptor in descriptors) rule(owner, name, descriptor, ProcedureRole.OPERATION, service) { receiverProcedure(functions = setOf(function)) }
    }

    private fun RuleBuilder.configuration(owner: String, name: String, descriptors: List<String>, service: CryptoService,
                                          parameter: ParameterRole? = null, index: Int = 0) {
        for (descriptor in descriptors) rule(owner, name, descriptor, ProcedureRole.CONFIGURATION, service) { call ->
            receiverProcedure(buildList {
                parameter?.let { add(call.parameter(index, it)) }
                if (owner == "java/security/KeyPairGenerator" && parameter == ParameterRole.PARAMETER_OBJECT) {
                    val spec = call.parameter(index, ParameterRole.PARAMETER_SET) { value ->
                        (value as? MetadataValue.Symbol)?.field?.let(JcaAlgorithms.pqcParameterSymbols::get)?.let(MetadataValue::Text)
                    }
                    // Constructor-created parameter objects are linked by the existing correlation;
                    // only add a direct symbolic parameter when it was actually recovered.
                    if (spec.evidence is ArgumentEvidence.Known || spec.evidence is ArgumentEvidence.Alternatives || spec.evidence is ArgumentEvidence.Conditional || spec.evidence is ArgumentEvidence.Partial)
                        add(spec)
                }
            })
        }
    }
}
