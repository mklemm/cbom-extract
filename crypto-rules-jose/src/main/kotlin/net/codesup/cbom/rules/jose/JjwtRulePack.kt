package net.codesup.cbom.rules.jose

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*

object JjwtRulePack : CryptoRulePack {
    private const val ROOT = "io/jsonwebtoken/"
    private const val SEC = ROOT + "security/"
    private const val BUILDER = ROOT + "JwtBuilder"
    private const val DOC = "https://github.com/jwtk/jjwt/blob/0.13.0/api/src/main/java/io/jsonwebtoken/"
    override val info = RulePackInfo("jjwt", "1.0.0", listOf(DOC, "https://github.com/jwtk/jjwt/tree/0.13.0", "https://www.rfc-editor.org/rfc/rfc7518"),
        listOf("jjwt-api 0.13.0", "jjwt-impl 0.13.0"))
    override val dependencies = listOf("jjwt-api", "jjwt-impl", "jjwt", "jjwt-jackson", "jjwt-gson", "jjwt-orgjson").map { CryptoDependencySelector("io.jsonwebtoken", it) }
    private val modern = JoseAlgorithms.signatures.filterKeys { it !in setOf("ES256K", "Ed25519", "Ed448") }.mapKeys { (id, _) ->
        apiSymbol(ROOT + "Jwts\$SIG", id, SEC + if (id.startsWith("HS")) "MacAlgorithm" else "SignatureAlgorithm")
    }
    private val legacy = JoseAlgorithms.signatures.filterKeys { it !in setOf("ES256K", "EdDSA", "Ed25519", "Ed448") }.mapKeys { (id, _) ->
        apiSymbol(ROOT + "SignatureAlgorithm", id)
    }
    private val enc = JoseAlgorithms.contentEncryption.filterKeys { it != "XC20P" }.mapKeys { (id, _) -> apiSymbol(ROOT + "Jwts\$ENC", JoseAlgorithms.encryptionField(id), SEC + "AeadAlgorithm") }
    private val keys = JoseAlgorithms.keyManagement.filterNot { it.startsWith("ECDH-1PU") || it in setOf("RSA-OAEP-384", "RSA-OAEP-512") }.associateBy { id ->
        apiSymbol(ROOT + "Jwts\$KEY", if (id == "dir") "DIRECT" else JoseAlgorithms.keyField(id),
            SEC + if (id.startsWith("A") && id.endsWith("KW")) "SecretKeyAlgorithm" else "KeyAlgorithm")
    }
    private data class SignRule(val signature: MethodSignature, val index: Int, val fields: Map<FieldSignature, CryptoAlgorithm>)
    private val signRules = listOf(
        SignRule(MethodSignature(BUILDER, "signWith", "(Ljava/security/Key;L${SEC}SecureDigestAlgorithm;)L$BUILDER;"), 1, modern),
        SignRule(MethodSignature(BUILDER, "signWith", "(Ljava/security/Key;L${ROOT}SignatureAlgorithm;)L$BUILDER;"), 1, legacy),
        SignRule(MethodSignature(BUILDER, "signWith", "(L${ROOT}SignatureAlgorithm;Ljava/security/Key;)L$BUILDER;"), 0, legacy),
        SignRule(MethodSignature(BUILDER, "signWith", "(L${ROOT}SignatureAlgorithm;[B)L$BUILDER;"), 0, legacy),
        SignRule(MethodSignature(BUILDER, "signWith", "(L${ROOT}SignatureAlgorithm;Ljava/lang/String;)L$BUILDER;"), 0, legacy),
    )
    private const val ENCRYPT = "(Ljava/security/Key;L${SEC}KeyAlgorithm;L${SEC}AeadAlgorithm;)L$BUILDER;"
    private const val ENCRYPT_DIRECT = "(Ljavax/crypto/SecretKey;L${SEC}AeadAlgorithm;)L$BUILDER;"
    override val metadata = metadataRules {
        for (rule in signRules) symbols(rule.signature, rule.index, rule.fields.keys)
        symbols(MethodSignature(BUILDER, "encryptWith", ENCRYPT), 1, keys.keys)
        symbols(MethodSignature(BUILDER, "encryptWith", ENCRYPT), 2, enc.keys)
        symbols(MethodSignature(BUILDER, "encryptWith", ENCRYPT_DIRECT), 1, enc.keys)
    }
    override val rules = cryptoRules({ "$DOC${it.removePrefix(ROOT)}.java" }) {
        for ((method, index, fields) in signRules) rule(method.owner, method.name, method.descriptor, ProcedureRole.CONFIGURATION, CryptoService.SIGNATURE) { call ->
            val (algorithm, source) = call.algorithmFrom(index) { (it as? MetadataValue.Symbol)?.field?.let(fields::get) }
            ProcedureNormalization(algorithm, source, listOf(call.parameter(index, ParameterRole.ALGORITHM)))
        }
        rule(BUILDER, "signWith", "(Ljava/security/Key;)L$BUILDER;", ProcedureRole.CONFIGURATION, CryptoService.SIGNATURE) {
            receiverProcedure() // JJWT chooses based on runtime key; do not assume a default.
        }
        for ((descriptor, index) in listOf(ENCRYPT to 2, ENCRYPT_DIRECT to 1)) rule(BUILDER, "encryptWith", descriptor,
            ProcedureRole.CONFIGURATION, CryptoService.CIPHER) { call ->
            val (algorithm, source) = call.algorithmFrom(index) { (it as? MetadataValue.Symbol)?.field?.let(enc::get) }
            ProcedureNormalization(algorithm, source, listOf(call.parameter(index, ParameterRole("contentEncryption")),
                if (index == 2) call.parameter(1, ParameterRole("keyManagement")) { value -> (value as? MetadataValue.Symbol)?.field?.let(keys::get)?.let(MetadataValue::Text) }
                else NormalizedParameter(ParameterRole("keyManagement"), ArgumentEvidence.Known(MetadataValue.Text("dir")))))
        }
        // A fluent builder may be reused, reconfigured or produce an unsecured token.
        rule(BUILDER, "compact", "()Ljava/lang/String;", ProcedureRole.OPERATION, CryptoService.OTHER) { receiverProcedure() }
        val parser = ROOT + "JwtParser"
        for ((name, result, service, function) in listOf(
            ParseRule("parseSignedClaims", "Jws", CryptoService.SIGNATURE, CryptoFunction.VERIFY),
            ParseRule("parseSignedContent", "Jws", CryptoService.SIGNATURE, CryptoFunction.VERIFY),
            ParseRule("parseEncryptedClaims", "Jwe", CryptoService.CIPHER, CryptoFunction.CIPHER_PROCESS),
            ParseRule("parseEncryptedContent", "Jwe", CryptoService.CIPHER, CryptoFunction.CIPHER_PROCESS),
        )) rule(parser, name, "(Ljava/lang/CharSequence;)L$ROOT$result;", ProcedureRole.OPERATION, service) {
            receiverProcedure(functions = setOf(function))
        }
    }
    private data class ParseRule(val name: String, val result: String, val service: CryptoService, val function: CryptoFunction)
}
