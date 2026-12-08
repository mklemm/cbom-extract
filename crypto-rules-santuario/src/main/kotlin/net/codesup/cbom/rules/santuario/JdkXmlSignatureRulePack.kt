package net.codesup.cbom.rules.santuario

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*

/** Java XML Digital Signature (JSR 105) API; no provider dependency is necessary. */
object JdkXmlSignatureRulePack : CryptoRulePack {
    private const val ROOT = "javax/xml/crypto/dsig/"
    private const val DOC = "https://docs.oracle.com/en/java/javase/25/docs/api/java.xml.crypto/"
    private const val FACTORY = ROOT + "XMLSignatureFactory"
    private const val SIGNATURE = ROOT + "XMLSignature"
    private const val REFERENCE = ROOT + "Reference"
    private const val HMAC_SPEC = ROOT + "spec/HMACParameterSpec"
    private const val PSS_SPEC = ROOT + "spec/RSAPSSParameterSpec"
    private const val SIGN_CONTEXT = ROOT + "XMLSignContext"
    private const val VALIDATE_CONTEXT = ROOT + "XMLValidateContext"
    private const val XML_STRUCTURE = "javax/xml/crypto/XMLStructure"
    private val methodSignatures = listOf(
        Triple(MethodSignature(FACTORY, "newSignatureMethod", "(Ljava/lang/String;L${ROOT}spec/SignatureMethodParameterSpec;)L${ROOT}SignatureMethod;"),
            CryptoService.SIGNATURE, XmlAlgorithmUris.signatures),
        Triple(MethodSignature(FACTORY, "newDigestMethod", "(Ljava/lang/String;L${ROOT}spec/DigestMethodParameterSpec;)L${ROOT}DigestMethod;"),
            CryptoService.DIGEST, XmlAlgorithmUris.digests))
    private val mechanismFactories = listOf("(Ljava/lang/String;)", "(Ljava/lang/String;Ljava/security/Provider;)",
        "(Ljava/lang/String;Ljava/lang/String;)").map { MethodSignature(FACTORY, "getInstance", it + "L$FACTORY;") }
    private val transforms = listOf(
        "newTransform" to "TransformParameterSpec",
        "newCanonicalizationMethod" to "C14NMethodParameterSpec"
    ).flatMap { (method, spec) ->
        val result = if (method == "newTransform") "Transform" else "CanonicalizationMethod"
        listOf("${ROOT}spec/$spec", XML_STRUCTURE).map { parameter ->
            MethodSignature(FACTORY, method, "(Ljava/lang/String;L$parameter;)L$ROOT$result;")
        }
    }

    override val info = RulePackInfo("jdk-xml-dsig", "1.1.0",
        listOf(DOC + "javax/xml/crypto/dsig/package-summary.html", "https://www.w3.org/TR/xmldsig-core1/"),
        listOf("Java XML Digital Signature API"))

    override val metadata = metadataRules {
        for ((method, _, algorithms) in methodSignatures) texts(method, 0, algorithms.keys)
        for (factory in mechanismFactories) texts(factory, 0, listOf("DOM"))
        for (method in transforms) texts(method, 0,
            if (method.name == "newTransform") XmlAlgorithmUris.transforms else XmlAlgorithmUris.canonicalization)
        integers(MethodSignature(HMAC_SPEC, "<init>", "(I)V"), 0, 1..512)
    }

    override fun correlate(finding: CryptoFinding, sources: CreationSourceLookup): CryptoFinding =
        JdkXmlSignatureFlow.correlate(finding, sources)

    private fun configuredResult(vararg arguments: Int, ordered: Set<Int> = emptySet(), receiver: Boolean = false) =
        CallEffect(ReceiverEffect.PRESERVE, borrowedArguments = arguments.toSet(),
            resultProvenance = ResultProvenance(arguments.toSet(), receiver, ordered))

    override val rules = cryptoRules({ "$DOC$it.html" }, ::standardReceiverEffect) {
        for (factory in mechanismFactories)
            rule(factory.owner, factory.name, factory.descriptor, ProcedureRole.FACTORY, CryptoService.OTHER) { call ->
                specification(listOf(call.parameter(0, ParameterRole("xmlMechanism"))))
            }
        rule(FACTORY, "getInstance", "()L$FACTORY;", ProcedureRole.FACTORY, CryptoService.OTHER) { specification() }

        for ((method, service, algorithms) in methodSignatures)
            rule(method.owner, method.name, method.descriptor, ProcedureRole.FACTORY, service,
                effect = configuredResult(1)) { call ->
                val (algorithm, source) = call.algorithmFrom(0) { (it as? MetadataValue.Text)?.value?.let(algorithms::get) }
                ProcedureNormalization(algorithm, source, listOf(call.parameter(0, ParameterRole.ALGORITHM),
                    call.parameter(1, ParameterRole.PARAMETER_OBJECT)))
            }
        for (method in transforms) rule(method.owner, method.name, method.descriptor, ProcedureRole.FACTORY, CryptoService.OTHER) { call ->
            val role = if (method.name == "newTransform") "xmlTransform" else "canonicalizationMethod"
            // XML canonicalization and transforms are metadata, not cryptographic primitives.
            specification(listOf(call.parameter(0, ParameterRole(role))))
        }
        rule(HMAC_SPEC, "<init>", "(I)V", ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.PARAMETER_SPECIFICATION) { call ->
            specification(listOf(call.parameter(0, ParameterRole("macOutputLength", ParameterUnit.BITS))))
        }
        rule(PSS_SPEC, "<init>", "(Ljava/security/spec/PSSParameterSpec;)V", ProcedureRole.PARAMETER_SPECIFICATION,
            CryptoService.PARAMETER_SPECIFICATION) { call -> specification(listOf(call.parameter(0, ParameterRole.PARAMETER_OBJECT))) }

        // The public contracts describe how these factories compose configuration inputs.
        // Their result provenance is independent of provider allocation or aliasing.
        for (tail in listOf("", "Ljava/util/List;Ljava/lang/String;Ljava/lang/String;",
            "Ljava/util/List;Ljava/lang/String;Ljava/lang/String;[B",
            "Ljava/util/List;Ljavax/xml/crypto/Data;Ljava/util/List;Ljava/lang/String;Ljava/lang/String;"))
            rule(FACTORY, "newReference", "(Ljava/lang/String;L${ROOT}DigestMethod;$tail)L$REFERENCE;",
                ProcedureRole.FACTORY, CryptoService.DIGEST, effect = configuredResult(1)) { call ->
                receiverProcedure(listOf(call.parameter(1, ParameterRole.PARAMETER_OBJECT)))
            }
        for (tail in listOf("", "Ljava/lang/String;"))
            rule(FACTORY, "newSignedInfo", "(L${ROOT}CanonicalizationMethod;L${ROOT}SignatureMethod;Ljava/util/List;$tail)L${ROOT}SignedInfo;",
                ProcedureRole.FACTORY, CryptoService.SIGNATURE, effect = configuredResult(1, 2, ordered = setOf(2))) { call ->
                receiverProcedure(listOf(call.parameter(1, ParameterRole.PARAMETER_OBJECT)))
            }
        for (tail in listOf("", "Ljava/util/List;Ljava/lang/String;Ljava/lang/String;"))
            rule(FACTORY, "newXMLSignature", "(L${ROOT}SignedInfo;L${ROOT}keyinfo/KeyInfo;$tail)L$SIGNATURE;",
                ProcedureRole.FACTORY, CryptoService.SIGNATURE, effect = configuredResult(0)) { call ->
                receiverProcedure(listOf(call.parameter(0, ParameterRole.PARAMETER_OBJECT)))
            }
        for (input in listOf(VALIDATE_CONTEXT, XML_STRUCTURE))
            rule(FACTORY, "unmarshalXMLSignature", "(L$input;)L$SIGNATURE;", ProcedureRole.FACTORY, CryptoService.SIGNATURE) {
                receiverProcedure()
            }

        rule(SIGNATURE, "sign", "(L$SIGN_CONTEXT;)V", ProcedureRole.OPERATION, CryptoService.SIGNATURE) {
            receiverProcedure(functions = setOf(CryptoFunction.SIGN))
        }
        rule(SIGNATURE, "getSignatureValue", "()L$SIGNATURE\$SignatureValue;", ProcedureRole.FACTORY,
            CryptoService.SIGNATURE, effect = configuredResult(receiver = true)) { receiverProcedure() }
        for ((owner, service) in listOf(SIGNATURE to CryptoService.SIGNATURE,
            (SIGNATURE + "\$SignatureValue") to CryptoService.SIGNATURE, REFERENCE to CryptoService.DIGEST))
            rule(owner, "validate", "(L$VALIDATE_CONTEXT;)Z", ProcedureRole.OPERATION, service) {
                receiverProcedure(functions = setOf(CryptoFunction.VERIFY))
            }
    }
}
