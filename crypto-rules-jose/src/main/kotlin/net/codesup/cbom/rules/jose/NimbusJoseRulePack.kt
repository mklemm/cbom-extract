package net.codesup.cbom.rules.jose

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*

object NimbusJoseRulePack : CryptoRulePack {
    private const val ROOT = "com/nimbusds/jose/"
    private const val DOC = "https://javadoc.io/doc/com.nimbusds/nimbus-jose-jwt/10.11/"
    override val info = RulePackInfo("nimbus-jose", "1.0.0", listOf(DOC, "https://connect2id.com/products/nimbus-jose-jwt",
        "https://www.rfc-editor.org/rfc/rfc7518"), listOf("nimbus-jose-jwt 10.11"))
    override val dependencies = listOf(CryptoDependencySelector("com.nimbusds", "nimbus-jose-jwt"))
    private val jws = JoseAlgorithms.signatures.mapKeys { (id, _) -> apiSymbol(ROOT + "JWSAlgorithm", id) }
    private val enc = JoseAlgorithms.contentEncryption.mapKeys { (id, _) -> apiSymbol(ROOT + "EncryptionMethod", JoseAlgorithms.encryptionField(id)) }
    private val keys = JoseAlgorithms.keyManagement.associateBy { apiSymbol(ROOT + "JWEAlgorithm", JoseAlgorithms.keyField(it)) }
    private val jwsHeaders = listOf(ROOT + "JWSHeader", ROOT + "JWSHeader\$Builder")
    private val jweHeaders = listOf(ROOT + "JWEHeader", ROOT + "JWEHeader\$Builder")
    private const val JWS_DESCRIPTOR = "(L${ROOT}JWSAlgorithm;)V"
    private const val JWE_DESCRIPTOR = "(L${ROOT}JWEAlgorithm;L${ROOT}EncryptionMethod;)V"
    private const val ENC_DESCRIPTOR = "(L${ROOT}EncryptionMethod;)V"
    override val metadata = metadataRules {
        for (header in jwsHeaders) symbols(MethodSignature(header, "<init>", JWS_DESCRIPTOR), 0, jws.keys)
        for (header in jweHeaders) {
            symbols(MethodSignature(header, "<init>", JWE_DESCRIPTOR), 0, keys.keys)
            symbols(MethodSignature(header, "<init>", JWE_DESCRIPTOR), 1, enc.keys)
            symbols(MethodSignature(header, "<init>", ENC_DESCRIPTOR), 0, enc.keys)
        }
        for ((type, algorithms) in listOf("JWSAlgorithm" to JoseAlgorithms.signatures, "EncryptionMethod" to JoseAlgorithms.contentEncryption))
            texts(MethodSignature(ROOT + type, "parse", "(Ljava/lang/String;)L$ROOT$type;"), 0, algorithms.keys)
    }
    override val rules = cryptoRules({ "$DOC${it.replace('$', '.')}.html" }, ::standardReceiverEffect) {
        for (header in jwsHeaders) rule(header, "<init>", JWS_DESCRIPTOR, ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.SIGNATURE) { call ->
            val (algorithm, source) = call.algorithmFrom(0) { (it as? MetadataValue.Symbol)?.field?.let(jws::get) }
            ProcedureNormalization(algorithm, source, listOf(call.parameter(0, ParameterRole.ALGORITHM)))
        }
        for (header in jweHeaders) {
            rule(header, "<init>", JWE_DESCRIPTOR, ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.CIPHER) { call ->
                val (algorithm, source) = call.algorithmFrom(1) { (it as? MetadataValue.Symbol)?.field?.let(enc::get) }
                ProcedureNormalization(algorithm, source, listOf(call.parameter(1, ParameterRole("contentEncryption")),
                    call.parameter(0, ParameterRole("keyManagement")) { value -> (value as? MetadataValue.Symbol)?.field?.let(keys::get)?.let(MetadataValue::Text) }))
            }
            rule(header, "<init>", ENC_DESCRIPTOR, ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.CIPHER) { call ->
                val (algorithm, source) = call.algorithmFrom(0) { (it as? MetadataValue.Symbol)?.field?.let(enc::get) }
                ProcedureNormalization(algorithm, source, listOf(call.parameter(0, ParameterRole("contentEncryption"))))
            }
        }
        for ((type, algorithms, service) in listOf(
            Triple("JWSAlgorithm", JoseAlgorithms.signatures, CryptoService.SIGNATURE),
            Triple("EncryptionMethod", JoseAlgorithms.contentEncryption, CryptoService.CIPHER),
        )) rule(ROOT + type, "parse", "(Ljava/lang/String;)L$ROOT$type;", ProcedureRole.PARAMETER_SPECIFICATION, service) { call ->
            val (algorithm, source) = call.algorithmFrom(0) { (it as? MetadataValue.Text)?.value?.let(algorithms::get) }
            ProcedureNormalization(algorithm, source, listOf(call.parameter(0, ParameterRole.ALGORITHM)))
        }
        for ((type, algorithmHeader, service) in listOf(
            Triple(ROOT + "JWSObject", "JWSHeader", CryptoService.SIGNATURE), Triple(ROOT + "JWEObject", "JWEHeader", CryptoService.CIPHER),
            Triple("com/nimbusds/jwt/SignedJWT", "JWSHeader", CryptoService.SIGNATURE), Triple("com/nimbusds/jwt/EncryptedJWT", "JWEHeader", CryptoService.CIPHER),
        )) {
            val payload = if (type.startsWith(ROOT)) ROOT + "Payload" else "com/nimbusds/jwt/JWTClaimsSet"
            rule(type, "<init>", "(L$ROOT$algorithmHeader;L$payload;)V", ProcedureRole.FACTORY, service) { call ->
                receiverProcedure(listOf(call.parameter(0, ParameterRole.PARAMETER_OBJECT)))
            }
        }
        rule(ROOT + "JWSObject", "sign", "(L${ROOT}JWSSigner;)V", ProcedureRole.OPERATION, CryptoService.SIGNATURE) { receiverProcedure(functions = setOf(CryptoFunction.SIGN)) }
        rule(ROOT + "JWSObject", "verify", "(L${ROOT}JWSVerifier;)Z", ProcedureRole.OPERATION, CryptoService.SIGNATURE) { receiverProcedure(functions = setOf(CryptoFunction.VERIFY)) }
        for ((name, type) in listOf("encrypt" to "JWEEncrypter", "decrypt" to "JWEDecrypter"))
            rule(ROOT + "JWEObject", name, "(L$ROOT$type;)V", ProcedureRole.OPERATION, CryptoService.CIPHER) {
                receiverProcedure(listOf(NormalizedParameter(ParameterRole.OPERATION_MODE, ArgumentEvidence.Known(MetadataValue.Text(name)))), setOf(CryptoFunction.CIPHER_PROCESS))
            }
    }
}
