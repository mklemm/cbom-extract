package net.codesup.cbom.rules.santuario

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*

/** XML security algorithm URIs are metadata; document contents, base/reference URIs and key material are not. */
object SantuarioRulePack : CryptoRulePack {
    private const val ROOT = "org/apache/xml/security/"
    private const val DOC = "https://santuario.apache.org/Java/api/"
    override val info = RulePackInfo("santuario", "1.2.0", listOf(DOC, "https://www.w3.org/TR/xmldsig-core1/", "https://www.w3.org/TR/xmlenc-core1/"), listOf("xmlsec 4.0.4"))
    override val dependencies = listOf(CryptoDependencySelector("org.apache.santuario", "xmlsec"))

    private val signatures = XmlAlgorithmUris.signatures
    private val digests = XmlAlgorithmUris.digests
    private val ciphers = XmlAlgorithmUris.ciphers
    private val signature = ROOT + "signature/XMLSignature"
    private val signatureAlgorithm = ROOT + "algorithms/SignatureAlgorithm"
    private val digest = ROOT + "algorithms/MessageDigestAlgorithm"
    private val cipher = ROOT + "encryption/XMLCipher"
    private const val REFERENCES = "signatureReferences"
    private const val TRANSFORMS = "L${ROOT}transforms/Transforms;"
    private val domTypes = setOf("org/w3c/dom/Document", "org/w3c/dom/Element", "org/w3c/dom/Node")
    override val mutableParameterTypes = domTypes + (ROOT + "transforms/Transforms")
    override val auxiliaryEffects = buildMap {
        val view = CallEffect(ReceiverEffect.PRESERVE, resultProvenance = ResultProvenance(receiver = true))
        for (owner in listOf(signature, ROOT + "signature/SignedInfo", ROOT + "utils/ElementProxy"))
            put(MethodSignature(owner, "getElement", "()Lorg/w3c/dom/Element;"), view)
        put(MethodSignature(signature, "getSignedInfo", "()L${ROOT}signature/SignedInfo;"), view)
        for (owner in domTypes) {
            put(MethodSignature(owner, "getFirstChild", "()Lorg/w3c/dom/Node;"), view)
            put(MethodSignature(owner, "getOwnerDocument", "()Lorg/w3c/dom/Document;"), view)
        }
        put(MethodSignature("org/w3c/dom/Document", "getDocumentElement", "()Lorg/w3c/dom/Element;"), view)
        put(MethodSignature("javax/xml/parsers/DocumentBuilder", "newDocument", "()Lorg/w3c/dom/Document;"),
            CallEffect(ReceiverEffect.PRESERVE, freshResult = true, instanceFactory = true))
        put(MethodSignature(ROOT + "transforms/Transforms", "<init>", "(Lorg/w3c/dom/Document;)V"),
            CallEffect(ReceiverEffect.PRESERVE, borrowedArguments = setOf(0)))
        put(MethodSignature(ROOT + "transforms/Transforms", "addTransform", "(Ljava/lang/String;)V"),
            CallEffect(ReceiverEffect.PRESERVE, invalidateDependents = true))
    }
    private data class AlgorithmRule(val method: MethodSignature, val index: Int, val service: CryptoService, val algorithms: Map<String, CryptoAlgorithm>, val role: ProcedureRole = ProcedureRole.FACTORY)
    private val algorithmRules = buildList {
        for (suffix in listOf("", "Ljava/security/Provider;", "I", "ILjava/security/Provider;", "Ljava/lang/String;", "Ljava/lang/String;Ljava/security/Provider;", "ILjava/lang/String;", "ILjava/lang/String;Ljava/security/Provider;Ljava/security/spec/AlgorithmParameterSpec;"))
            add(AlgorithmRule(MethodSignature(signature, "<init>", "(Lorg/w3c/dom/Document;Ljava/lang/String;Ljava/lang/String;$suffix)V"), 2, CryptoService.SIGNATURE, signatures))
        for (suffix in listOf("", "Ljava/security/Provider;", "I", "ILjava/security/Provider;", "Ljava/security/Provider;Ljava/security/spec/AlgorithmParameterSpec;"))
            add(AlgorithmRule(MethodSignature(signatureAlgorithm, "<init>", "(Lorg/w3c/dom/Document;Ljava/lang/String;$suffix)V"), 1, CryptoService.SIGNATURE, signatures))
        add(AlgorithmRule(MethodSignature(digest, "getInstance", "(Lorg/w3c/dom/Document;Ljava/lang/String;)L$digest;"), 1, CryptoService.DIGEST, digests))
        for (suffix in listOf("", "Ljava/lang/String;Ljava/lang/String;"))
            add(AlgorithmRule(MethodSignature(signature, "addDocument", "(Ljava/lang/String;${TRANSFORMS}Ljava/lang/String;$suffix)V"), 2, CryptoService.DIGEST, digests, ProcedureRole.CONFIGURATION))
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
            effect = when {
                method.name == "addDocument" -> referenceEffect(setOf(1))
                method.owner == signature -> CallEffect(ReceiverEffect.INITIALIZE,
                    borrowedArguments = setOf(0), capturedArguments = setOf(0))
                else -> null
            }) { call ->
            val (algorithm, source) = call.algorithmFrom(index) { (it as? MetadataValue.Text)?.value?.let(algorithms::get) }
            ProcedureNormalization(algorithm, source, listOf(call.parameter(index, ParameterRole.ALGORITHM)))
        }
        for ((descriptor, borrowed) in listOf("(Ljava/lang/String;)V" to emptySet(),
            "(Ljava/lang/String;$TRANSFORMS)V" to setOf(1)))
            rule(signature, "addDocument", descriptor, ProcedureRole.CONFIGURATION, CryptoService.DIGEST,
                effect = referenceEffect(borrowed)) { fixedAlgorithm(digests.getValue(XmlAlgorithmUris.DS + "sha1"), signature) }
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

    private fun referenceEffect(transforms: Set<Int>) = CallEffect(ReceiverEffect.APPEND, configurationSlot = REFERENCES,
        borrowedArguments = transforms, capturedArguments = transforms)

    override fun correlate(finding: CryptoFinding, sources: CreationSourceLookup): CryptoFinding {
        val invocation = finding.occurrence.invocation
        if (finding.role != ProcedureRole.OPERATION || invocation.match.declaration.owner != signature) return finding
        val state = invocation.receiverState?.definiteCandidate() ?: return finding
        val constructors = sources.resolve(finding, invocation.receiverState)
        if (constructors.hasUnknownAlternative || constructors.findings.any { it.rule.pack.id != info.id || it.role != ProcedureRole.FACTORY })
            return finding
        val references = state.additions(REFERENCES)?.mapIndexed { index, calls ->
            val configurations = sources.reaching(finding, calls)
            digestEvidence(index, configurations.findings.map { it to ConfigurationPath(it.id, emptyList()) },
                configurations.hasUnknownAlternative)
        } ?: return finding
        return finding.copy(procedure = finding.procedure.copy(referenceDigests = references))
    }
    private data class Operation(val owner: String, val name: String, val descriptor: String, val service: CryptoService, val function: CryptoFunction)
}
