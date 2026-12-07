package net.codesup.cbom.rules.tink

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*

/** Tink separates algorithm parameters/keysets from primitive interfaces. An interface
 * operation alone establishes the service, not a particular algorithm or keyset. */
object TinkRulePack : CryptoRulePack {
    private const val ROOT = "com/google/crypto/tink/"
    private const val DOC = "https://github.com/tink-crypto/tink-java/tree/v1.24.0/src/main/java/com/google/crypto/tink"
    override val info = RulePackInfo("tink", "1.0.0", listOf(DOC, "https://developers.google.com/tink"), listOf("tink 1.24.0"))
    override val dependencies = listOf(CryptoDependencySelector("com.google.crypto.tink", "tink"),
        CryptoDependencySelector("com.google.crypto.tink", "tink-android"))

    private data class Template(val name: String, val algorithm: CryptoAlgorithm, val tagBits: Int? = null)
    private val templates = linkedMapOf<FieldSignature, Template>().apply {
        fun add(group: String, owner: String, name: String, type: String, algorithm: CryptoAlgorithm, tagBits: Int? = null) {
            put(apiSymbol("$ROOT$group/$owner", name, "$ROOT$group/$type"), Template(name, algorithm, tagBits))
        }
        for (bits in listOf(128, 256)) {
            add("aead", "PredefinedAeadParameters", "AES${bits}_GCM", "AesGcmParameters", CanonicalAlgorithms.aesGcm(bits), 128)
            add("aead", "PredefinedAeadParameters", "AES${bits}_EAX", "AesEaxParameters", CryptoAlgorithm("AES-$bits-EAX", "AES", CryptoPrimitive.AEAD,
                mode = "EAX", keySizeBits = bits))
            add("aead", "PredefinedAeadParameters", "AES${bits}_CTR_HMAC_SHA256", "AesCtrHmacAeadParameters", CryptoAlgorithm("AES-$bits-CTR-HMAC-SHA-256", "AES", CryptoPrimitive.AEAD,
                mode = "CTR", digest = "SHA-256", keySizeBits = bits))
        }
        add("aead", "PredefinedAeadParameters", "CHACHA20_POLY1305", "ChaCha20Poly1305Parameters", CryptoAlgorithm("ChaCha20-Poly1305", "ChaCha20", CryptoPrimitive.AEAD, keySizeBits = 256))
        add("aead", "PredefinedAeadParameters", "XCHACHA20_POLY1305", "XChaCha20Poly1305Parameters", CryptoAlgorithm("XChaCha20-Poly1305", "ChaCha20", CryptoPrimitive.AEAD, keySizeBits = 256))
        for ((hash, tag) in listOf(256 to 128, 256 to 256, 512 to 256, 512 to 512))
            add("mac", "PredefinedMacParameters", "HMAC_SHA${hash}_${tag}BITTAG", "HmacParameters", CanonicalAlgorithms.hmac("SHA-$hash"), tag)
        add("mac", "PredefinedMacParameters", "AES_CMAC", "AesCmacParameters", CryptoAlgorithm("CMAC-AES", "CMAC", CryptoPrimitive.MAC))
        for ((bits, digest) in listOf(256 to 256, 384 to 384, 521 to 512))
            add("signature", "PredefinedSignatureParameters", "ECDSA_P$bits", "EcdsaParameters", CryptoAlgorithm("ECDSA-SHA-$digest", "ECDSA", CryptoPrimitive.SIGNATURE,
                digest = "SHA-$digest", curve = "nist/P-$bits"))
        add("signature", "PredefinedSignatureParameters", "ED25519", "Ed25519Parameters", CanonicalAlgorithms.edDsa("Ed25519"))
        add("signature", "PredefinedSignatureParameters", "ML_DSA_65", "MlDsaParameters", CanonicalAlgorithms.pqc("ML-DSA-65", "ML-DSA", CryptoPrimitive.SIGNATURE))
        add("signature", "PredefinedSignatureParameters", "SLH_DSA_SHA2_128S", "SlhDsaParameters", CanonicalAlgorithms.pqc("SLH-DSA-SHA2-128s", "SLH-DSA", CryptoPrimitive.SIGNATURE))
    }
    // Registry names are separate from typed predefined parameters. Only documented names
    // from the curated set are accepted; don't interpret arbitrary names as algorithms.
    private val namedTemplates = buildMap {
        templates.values.forEach { put(it.name, it) }
        for (bits in listOf(128, 256)) put("AES${bits}_GCM_RAW", getValue("AES${bits}_GCM"))
    }
    private val namedMethods = listOf(
        MethodSignature(ROOT + "KeyTemplates", "get", "(Ljava/lang/String;)L${ROOT}KeyTemplate;"),
        MethodSignature(ROOT + "KeysetHandle", "generateEntryFromParametersName", "(Ljava/lang/String;)L${ROOT}KeysetHandle\$Builder\$Entry;"),
    )
    private val parameterMethods = listOf(
        MethodSignature(ROOT + "KeysetHandle", "generateNew", "(L${ROOT}Parameters;)L${ROOT}KeysetHandle;"),
        MethodSignature(ROOT + "KeysetHandle", "generateNew", "(L${ROOT}Parameters;L${ROOT}Configuration;)L${ROOT}KeysetHandle;"),
        MethodSignature(ROOT + "KeysetHandle", "generateEntryFromParameters", "(L${ROOT}Parameters;)L${ROOT}KeysetHandle\$Builder\$Entry;"),
    )
    override val metadata = metadataRules {
        for (method in namedMethods) texts(method, 0, namedTemplates.keys)
        for (method in parameterMethods) symbols(method, 0, templates.keys)
    }

    override val rules = cryptoRules({ "$DOC/${it.removePrefix(ROOT)}.java" }) {
        for (method in namedMethods) rule(method.owner, method.name, method.descriptor,
            if (method.name == "get") ProcedureRole.PARAMETER_SPECIFICATION else ProcedureRole.FACTORY, CryptoService.KEY_SPECIFICATION,
            effect = CallEffect(ReceiverEffect.NONE, freshResult = true)) { call ->
            normalizeTemplate(call) { (it as? MetadataValue.Text)?.value?.let(namedTemplates::get) }
        }
        for (method in parameterMethods) rule(method.owner, method.name, method.descriptor, ProcedureRole.FACTORY, CryptoService.KEY_GENERATOR,
            effect = CallEffect(ReceiverEffect.NONE, freshResult = true)) { call ->
            normalizeTemplate(call, setOf(CryptoFunction.GENERATE_KEY)) { (it as? MetadataValue.Symbol)?.field?.let(templates::get) }
        }
        for (type in listOf("KeyTemplate", "proto/KeyTemplate")) rule(ROOT + "KeysetHandle", "generateNew", "(L$ROOT$type;)L${ROOT}KeysetHandle;",
            ProcedureRole.FACTORY, CryptoService.KEY_GENERATOR, effect = CallEffect(ReceiverEffect.NONE, freshResult = true)) { call ->
            receiverProcedure(listOf(call.parameter(0, ParameterRole.PARAMETER_OBJECT)), setOf(CryptoFunction.GENERATE_KEY))
        }
        for (descriptor in listOf("(Ljava/lang/Class;)Ljava/lang/Object;", "(L${ROOT}Configuration;Ljava/lang/Class;)Ljava/lang/Object;"))
            rule(ROOT + "KeysetHandle", "getPrimitive", descriptor, ProcedureRole.FACTORY, CryptoService.OTHER,
                effect = CallEffect(ReceiverEffect.PRESERVE)) { receiverProcedure() }

        for ((owner, methods) in listOf("Aead" to listOf("encrypt", "decrypt"), "DeterministicAead" to listOf("encryptDeterministically", "decryptDeterministically"),
            "HybridEncrypt" to listOf("encrypt"), "HybridDecrypt" to listOf("decrypt"))) {
            for (method in methods) rule(ROOT + owner, method, "([B[B)[B", ProcedureRole.OPERATION, CryptoService.CIPHER,
                effect = CallEffect(ReceiverEffect.PRESERVE)) {
                val direction = if (method.startsWith("encrypt")) "encrypt" else "decrypt"
                receiverProcedure(listOf(NormalizedParameter(ParameterRole.OPERATION_MODE, ArgumentEvidence.Known(MetadataValue.Text(direction)))),
                    setOf(CryptoFunction.CIPHER_PROCESS))
            }
        }
        for ((owner, name, descriptor, service, function) in listOf(
            Operation("Mac", "computeMac", "([B)[B", CryptoService.MAC, CryptoFunction.MAC),
            Operation("Mac", "verifyMac", "([B[B)V", CryptoService.MAC, CryptoFunction.VERIFY),
            Operation("PublicKeySign", "sign", "([B)[B", CryptoService.SIGNATURE, CryptoFunction.SIGN),
            Operation("PublicKeyVerify", "verify", "([B[B)V", CryptoService.SIGNATURE, CryptoFunction.VERIFY),
        )) rule(ROOT + owner, name, descriptor, ProcedureRole.OPERATION, service, effect = CallEffect(ReceiverEffect.PRESERVE)) {
            receiverProcedure(functions = setOf(function))
        }
    }

    private data class Operation(val owner: String, val name: String, val descriptor: String, val service: CryptoService, val function: CryptoFunction)

    private fun normalizeTemplate(call: Invocation, functions: Set<CryptoFunction> = emptySet(), lookup: (MetadataValue) -> Template?): ProcedureNormalization {
        val (algorithm, source) = call.algorithmFrom(0) { lookup(it)?.algorithm }
        return ProcedureNormalization(algorithm, source, listOf(call.parameter(0, ParameterRole.PARAMETER_SET),
            call.parameter(0, ParameterRole.TAG_SIZE) { value -> lookup(value)?.tagBits?.let(MetadataValue::Integer) }), functions)
    }
}
