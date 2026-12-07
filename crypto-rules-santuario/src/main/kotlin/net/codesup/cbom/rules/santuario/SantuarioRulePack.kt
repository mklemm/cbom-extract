package net.codesup.cbom.rules.santuario

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*

/** XML security algorithm URIs are metadata; document contents, base/reference URIs and key material are not. */
object SantuarioRulePack : CryptoRulePack {
    private const val ROOT = "org/apache/xml/security/"
    private const val DOC = "https://santuario.apache.org/Java/api/"
    private const val DS = "http://www.w3.org/2000/09/xmldsig#"
    private const val MORE = "http://www.w3.org/2001/04/xmldsig-more#"
    private const val ENC = "http://www.w3.org/2001/04/xmlenc#"
    private const val ENC11 = "http://www.w3.org/2009/xmlenc11#"
    override val info = RulePackInfo("santuario", "1.0.0", listOf(DOC, "https://www.w3.org/TR/xmldsig-core1/", "https://www.w3.org/TR/xmlenc-core1/"), listOf("xmlsec 4.0.4"))
    override val dependencies = listOf(CryptoDependencySelector("org.apache.santuario", "xmlsec"))

    private val signatures = buildMap {
        put(DS + "rsa-sha1", CanonicalAlgorithms.rsaPkcs1Signature("SHA-1"))
        put(DS + "hmac-sha1", CanonicalAlgorithms.hmac("SHA-1"))
        for (bits in listOf(224, 256, 384, 512)) {
            put(MORE + "rsa-sha$bits", CanonicalAlgorithms.rsaPkcs1Signature("SHA-$bits"))
            put(MORE + "ecdsa-sha$bits", CryptoAlgorithm("ECDSA-SHA-$bits", "ECDSA", CryptoPrimitive.SIGNATURE, digest = "SHA-$bits"))
            put(MORE + "hmac-sha$bits", CanonicalAlgorithms.hmac("SHA-$bits"))
            put("http://www.w3.org/2007/05/xmldsig-more#sha$bits-rsa-MGF1", CanonicalAlgorithms.rsaPss("SHA-$bits"))
        }
    }
    private val digests = mapOf(DS + "sha1" to CanonicalAlgorithms.hash("SHA-1"), ENC + "sha256" to CanonicalAlgorithms.hash("SHA-256"),
        MORE + "sha224" to CanonicalAlgorithms.hash("SHA-224"), MORE + "sha384" to CanonicalAlgorithms.hash("SHA-384"),
        ENC + "sha512" to CanonicalAlgorithms.hash("SHA-512"))
    private val ciphers = buildMap {
        for (bits in listOf(128, 192, 256)) {
            put(ENC11 + "aes$bits-gcm", CanonicalAlgorithms.aesGcm(bits))
            put(ENC + "aes$bits-cbc", CryptoAlgorithm("AES-$bits-CBC", "AES", CryptoPrimitive.BLOCK_CIPHER, mode = "CBC", keySizeBits = bits))
            put(ENC + "kw-aes$bits", CryptoAlgorithm("AES-$bits-KW", "AES", CryptoPrimitive.BLOCK_CIPHER, mode = "KW", keySizeBits = bits))
        }
        put(ENC + "rsa-1_5", CryptoAlgorithm("RSA-PKCS1-1.5", "RSAES-PKCS1", CryptoPrimitive.ASYMMETRIC_CIPHER, padding = "PKCS1-v1_5"))
        // XML Encryption 1.0 fixes SHA-1 for MGF1 but can specify a digest separately.
        for (uri in listOf(ENC + "rsa-oaep-mgf1p", ENC11 + "rsa-oaep"))
            put(uri, CryptoAlgorithm("RSA-OAEP", "RSAES-OAEP", CryptoPrimitive.ASYMMETRIC_CIPHER, padding = "OAEP"))
    }
    private val signature = ROOT + "signature/XMLSignature"
    private val signatureAlgorithm = ROOT + "algorithms/SignatureAlgorithm"
    private val digest = ROOT + "algorithms/MessageDigestAlgorithm"
    private val cipher = ROOT + "encryption/XMLCipher"
    private data class AlgorithmRule(val method: MethodSignature, val index: Int, val service: CryptoService, val algorithms: Map<String, CryptoAlgorithm>, val role: ProcedureRole = ProcedureRole.FACTORY)
    private val algorithmRules = buildList {
        for (suffix in listOf("", "Ljava/security/Provider;", "I", "ILjava/security/Provider;", "Ljava/lang/String;", "Ljava/lang/String;Ljava/security/Provider;", "ILjava/lang/String;"))
            add(AlgorithmRule(MethodSignature(signature, "<init>", "(Lorg/w3c/dom/Document;Ljava/lang/String;Ljava/lang/String;$suffix)V"), 2, CryptoService.SIGNATURE, signatures))
        for (suffix in listOf("", "Ljava/security/Provider;", "I", "ILjava/security/Provider;", "Ljava/security/Provider;Ljava/security/spec/AlgorithmParameterSpec;"))
            add(AlgorithmRule(MethodSignature(signatureAlgorithm, "<init>", "(Lorg/w3c/dom/Document;Ljava/lang/String;$suffix)V"), 1, CryptoService.SIGNATURE, signatures))
        add(AlgorithmRule(MethodSignature(digest, "getInstance", "(Lorg/w3c/dom/Document;Ljava/lang/String;)L$digest;"), 1, CryptoService.DIGEST, digests))
        add(AlgorithmRule(MethodSignature(signature, "addDocument", "(Ljava/lang/String;L${ROOT}transforms/Transforms;Ljava/lang/String;)V"), 2, CryptoService.DIGEST, digests, ProcedureRole.CONFIGURATION))
        for (suffix in listOf("", "Ljava/lang/String;", "Ljava/lang/String;Ljava/lang/String;"))
            add(AlgorithmRule(MethodSignature(cipher, "getInstance", "(Ljava/lang/String;$suffix)L$cipher;"), 0, CryptoService.CIPHER, ciphers))
        add(AlgorithmRule(MethodSignature(cipher, "getInstance", "(L${ROOT}encryption/Serializer;Ljava/lang/String;)L$cipher;"), 1, CryptoService.CIPHER, ciphers))
    }
    override val metadata = metadataRules {
        for (entry in algorithmRules) texts(entry.method, entry.index, entry.algorithms.keys)
        integers(MethodSignature(cipher, "init", "(ILjava/security/Key;)V"), 0, listOf(1, 2, 3, 4))
    }

    override val rules = cryptoRules({ "$DOC$it.html" }, ::standardReceiverEffect) {
        for ((method, index, service, algorithms, role) in algorithmRules) rule(method.owner, method.name, method.descriptor, role, service,
            effect = if (role == ProcedureRole.CONFIGURATION) CallEffect(ReceiverEffect.PRESERVE) else null) { call ->
            val (algorithm, source) = call.algorithmFrom(index) { (it as? MetadataValue.Text)?.value?.let(algorithms::get) }
            ProcedureNormalization(algorithm, source, listOf(call.parameter(index, ParameterRole.ALGORITHM)))
        }
        // Parsing or choosing a cipher without an explicit algorithm cannot establish a procedure.
        rule(cipher, "getInstance", "()L$cipher;", ProcedureRole.FACTORY, CryptoService.CIPHER) { receiverProcedure() }
        rule(cipher, "init", "(ILjava/security/Key;)V", ProcedureRole.CONFIGURATION, CryptoService.CIPHER) { call ->
            receiverProcedure(listOf(call.parameter(0, ParameterRole.OPERATION_MODE) { value ->
                (value as? MetadataValue.Integer)?.value?.let { mapOf(1 to "encrypt", 2 to "decrypt", 3 to "wrap", 4 to "unwrap")[it] }?.let(MetadataValue::Text)
            }))
        }
        for ((owner, name, descriptor, service, function) in listOf(
            Operation(signature, "sign", "(Ljava/security/Key;)V", CryptoService.SIGNATURE, CryptoFunction.SIGN),
            Operation(signature, "checkSignatureValue", "(Ljava/security/Key;)Z", CryptoService.SIGNATURE, CryptoFunction.VERIFY),
            Operation(signature, "checkSignatureValue", "(Ljava/security/cert/X509Certificate;)Z", CryptoService.SIGNATURE, CryptoFunction.VERIFY),
            Operation(signatureAlgorithm, "sign", "()[B", CryptoService.SIGNATURE, CryptoFunction.SIGN),
            Operation(signatureAlgorithm, "verify", "([B)Z", CryptoService.SIGNATURE, CryptoFunction.VERIFY),
            Operation(digest, "digest", "()[B", CryptoService.DIGEST, CryptoFunction.DIGEST),
            Operation(digest, "digest", "([B)[B", CryptoService.DIGEST, CryptoFunction.DIGEST),
            Operation(digest, "digest", "([BII)I", CryptoService.DIGEST, CryptoFunction.DIGEST),
            Operation(cipher, "doFinal", "(Lorg/w3c/dom/Document;Lorg/w3c/dom/Element;)Lorg/w3c/dom/Document;", CryptoService.CIPHER, CryptoFunction.CIPHER_PROCESS),
            Operation(cipher, "doFinal", "(Lorg/w3c/dom/Document;Lorg/w3c/dom/Element;Z)Lorg/w3c/dom/Document;", CryptoService.CIPHER, CryptoFunction.CIPHER_PROCESS),
            Operation(cipher, "doFinal", "(Lorg/w3c/dom/Document;Lorg/w3c/dom/Document;)Lorg/w3c/dom/Document;", CryptoService.CIPHER, CryptoFunction.CIPHER_PROCESS),
            Operation(cipher, "encryptKey", "(Lorg/w3c/dom/Document;Ljava/security/Key;)L${ROOT}encryption/EncryptedKey;", CryptoService.CIPHER, CryptoFunction.WRAP_KEY),
            Operation(cipher, "decryptKey", "(L${ROOT}encryption/EncryptedKey;Ljava/lang/String;)Ljava/security/Key;", CryptoService.CIPHER, CryptoFunction.UNWRAP_KEY),
            Operation(cipher, "decryptKey", "(L${ROOT}encryption/EncryptedKey;)Ljava/security/Key;", CryptoService.CIPHER, CryptoFunction.UNWRAP_KEY),
        )) rule(owner, name, descriptor, ProcedureRole.OPERATION, service) { receiverProcedure(functions = setOf(function)) }
    }
    private data class Operation(val owner: String, val name: String, val descriptor: String, val service: CryptoService, val function: CryptoFunction)
}
