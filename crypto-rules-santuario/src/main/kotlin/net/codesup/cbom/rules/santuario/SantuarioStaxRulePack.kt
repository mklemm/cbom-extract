package net.codesup.cbom.rules.santuario

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*

/** Record configured signing at writer creation. Actual processing takes place as XML is written. */
object SantuarioStaxRulePack : CryptoRulePack {
    private const val ROOT = "org/apache/xml/security/stax/ext/"
    private const val DOC = "https://santuario.apache.org/Java/api/"
    private const val PROPERTIES = ROOT + "XMLSecurityProperties"
    private const val XMLSEC = ROOT + "XMLSec"
    private const val OUTBOUND = ROOT + "OutboundXMLSec"
    private const val INBOUND = ROOT + "InboundXMLSec"
    private const val CONSTANTS = ROOT + "XMLSecurityConstants"
    private const val ACTION = CONSTANTS + "\$Action"
    private const val LISTENER = "org/apache/xml/security/stax/securityEvent/SecurityEventListener"
    private const val PART = ROOT + "SecurePart"
    private const val MODIFIER = PART + "\$Modifier"
    private const val SIGNATURE_PARTS = "signatureParts"
    private const val ACTIONS = "securityActions"
    private const val PART_DIGEST = "partDigestAlgorithm"

    override val info = RulePackInfo("santuario-stax", "1.1.0",
        listOf(DOC, "https://www.w3.org/TR/xmldsig-core1/", "https://www.w3.org/TR/xmlenc-core1/"), listOf("xmlsec 4.0.4"))
    override val dependencies = listOf(CryptoDependencySelector("org.apache.santuario", "xmlsec"))

    private data class AlgorithmSetting(val method: String, val slot: String, val service: CryptoService,
                                        val algorithms: Map<String, CryptoAlgorithm>)

    private val algorithmSettings = listOf(
        AlgorithmSetting("setSignatureAlgorithm", "signatureAlgorithm", CryptoService.SIGNATURE, XmlAlgorithmUris.signatures),
        AlgorithmSetting("setSignatureDigestAlgorithm", "signatureDigestAlgorithm", CryptoService.DIGEST, XmlAlgorithmUris.digests),
        AlgorithmSetting("setEncryptionSymAlgorithm", "contentEncryption", CryptoService.CIPHER, XmlAlgorithmUris.contentCiphers),
        AlgorithmSetting("setEncryptionKeyTransportAlgorithm", "keyTransportAlgorithm", CryptoService.CIPHER, XmlAlgorithmUris.keyTransport),
        AlgorithmSetting("setEncryptionKeyTransportDigestAlgorithm", "keyTransportDigest", CryptoService.DIGEST, XmlAlgorithmUris.digests),
    )
    private val actionFields = listOf("SIGNATURE", "ENCRYPTION").associateBy { apiSymbol(CONSTANTS, it, ACTION) }
    private val actionMethod = MethodSignature(PROPERTIES, "addAction", "(L$ACTION;)V")
    private const val STRING_SETTER = "(Ljava/lang/String;)V"
    private val digestConstructors = listOf(
        "(Ljavax/xml/namespace/QName;L$MODIFIER;[Ljava/lang/String;Ljava/lang/String;)V" to 3,
        "(Ljavax/xml/namespace/QName;ZL$MODIFIER;[Ljava/lang/String;Ljava/lang/String;)V" to 4,
        "(Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)V" to 2)

    override val metadata = metadataRules {
        for (setting in algorithmSettings)
            texts(MethodSignature(PROPERTIES, setting.method, STRING_SETTER), 0, setting.algorithms.keys)
        texts(MethodSignature(PROPERTIES, "setSignatureCanonicalizationAlgorithm", STRING_SETTER), 0, XmlAlgorithmUris.canonicalization)
        texts(MethodSignature(PROPERTIES, "setEncryptionKeyTransportMGFAlgorithm", STRING_SETTER), 0, XmlAlgorithmUris.mgf.keys)
        symbols(actionMethod, 0, actionFields.keys)
        texts(MethodSignature(PART, "setDigestMethod", STRING_SETTER), 0, XmlAlgorithmUris.digests.keys)
        texts(MethodSignature(PART, "setTransforms", "([Ljava/lang/String;)V"), 0, XmlAlgorithmUris.transforms, array = true)
        for ((descriptor, index) in digestConstructors) {
            val method = MethodSignature(PART, "<init>", descriptor)
            texts(method, index, XmlAlgorithmUris.digests.keys)
            texts(method, index - 1, XmlAlgorithmUris.transforms, array = true)
        }
    }

    private fun direction(value: String) = NormalizedParameter(ParameterRole("securityDirection"), ArgumentEvidence.Known(MetadataValue.Text(value)))

    override val rules = cryptoRules({ "$DOC$it.html" }, ::standardReceiverEffect) {
        rule(PROPERTIES, "<init>", "()V", ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.PARAMETER_SPECIFICATION) {
            specification()
        }
        for (descriptor in listOf("(L$MODIFIER;)V", "(Ljavax/xml/namespace/QName;L$MODIFIER;)V",
            "(Ljavax/xml/namespace/QName;ZL$MODIFIER;)V", "(Ljava/lang/String;)V", "(Ljava/lang/String;L$MODIFIER;)V"))
            rule(PART, "<init>", descriptor, ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.PARAMETER_SPECIFICATION) { specification() }
        for ((descriptor, index) in digestConstructors)
            rule(PART, "<init>", descriptor, ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.DIGEST) { call ->
                val (algorithm, source) = call.algorithmFrom(index) { (it as? MetadataValue.Text)?.value?.let(XmlAlgorithmUris.digests::get) }
                ProcedureNormalization(algorithm, source, listOf(call.parameter(index, ParameterRole("partDigestAlgorithm")),
                    call.parameter(index - 1, ParameterRole("xmlTransforms"))))
            }
        rule(PART, "setDigestMethod", STRING_SETTER, ProcedureRole.CONFIGURATION, CryptoService.DIGEST,
            effect = CallEffect(ReceiverEffect.CONFIGURE, configurationSlot = PART_DIGEST)) { call ->
            val (algorithm, source) = call.algorithmFrom(0) { (it as? MetadataValue.Text)?.value?.let(XmlAlgorithmUris.digests::get) }
            ProcedureNormalization(algorithm, source, listOf(call.parameter(0, ParameterRole("partDigestAlgorithm"))))
        }
        rule(PART, "setTransforms", "([Ljava/lang/String;)V", ProcedureRole.CONFIGURATION, CryptoService.OTHER,
            effect = CallEffect(ReceiverEffect.CONFIGURE, configurationSlot = "xmlTransforms")) { call ->
            specification(listOf(call.parameter(0, ParameterRole("xmlTransforms"))))
        }
        for (setting in algorithmSettings) rule(PROPERTIES, setting.method, STRING_SETTER, ProcedureRole.CONFIGURATION, setting.service,
            effect = CallEffect(ReceiverEffect.CONFIGURE, configurationSlot = setting.slot)) { call ->
            val (algorithm, source) = call.algorithmFrom(0) { (it as? MetadataValue.Text)?.value?.let(setting.algorithms::get) }
            ProcedureNormalization(algorithm, source, listOf(call.parameter(0, ParameterRole(setting.slot))))
        }
        rule(PROPERTIES, "setSignatureCanonicalizationAlgorithm", STRING_SETTER, ProcedureRole.CONFIGURATION, CryptoService.OTHER,
            effect = CallEffect(ReceiverEffect.CONFIGURE, configurationSlot = "canonicalizationMethod")) { call ->
            specification(listOf(call.parameter(0, ParameterRole("canonicalizationMethod"))))
        }
        rule(PROPERTIES, "setEncryptionKeyTransportMGFAlgorithm", STRING_SETTER, ProcedureRole.CONFIGURATION, CryptoService.OTHER,
            effect = CallEffect(ReceiverEffect.CONFIGURE, configurationSlot = "maskGenerationAlgorithm")) { call ->
            specification(listOf(call.parameter(0, ParameterRole("maskGenerationAlgorithm")) {
                (it as? MetadataValue.Text)?.value?.let(XmlAlgorithmUris.mgf::get)?.let(MetadataValue::Text)
            }))
        }
        // Actions are additive or list-valued; do not model addAction as a last-write-wins slot.
        rule(PROPERTIES, actionMethod.name, actionMethod.descriptor, ProcedureRole.CONFIGURATION, CryptoService.OTHER,
            effect = CallEffect(ReceiverEffect.APPEND, configurationSlot = ACTIONS)) { call ->
            specification(listOf(call.parameter(0, ParameterRole("securityAction")) {
                (it as? MetadataValue.Symbol)?.field?.let(actionFields::get)?.let(MetadataValue::Text)
            }))
        }
        rule(PROPERTIES, "setActions", "(Ljava/util/List;)V", ProcedureRole.CONFIGURATION, CryptoService.OTHER,
            effect = CallEffect.UNKNOWN) { call ->
            specification(listOf(call.parameter(0, ParameterRole("securityActions"))))
        }
        // Separate property fields are not evidence of key bytes, certificates, XML selectors or OAEP label bytes.
        for ((method, descriptor) in listOf(
            "setSignatureKey" to "(Ljava/security/Key;)V",
            "setSignatureVerificationKey" to "(Ljava/security/Key;)V",
            "setEncryptionKey" to "(Ljava/security/Key;)V",
            "setEncryptionTransportKey" to "(Ljava/security/Key;)V",
            "setDecryptionKey" to "(Ljava/security/Key;)V",
            "setSignatureCerts" to "([Ljava/security/cert/X509Certificate;)V",
            "setEncryptionUseThisCertificate" to "(Ljava/security/cert/X509Certificate;)V",
            "setEncryptionKeyTransportOAEPParams" to "([B)V",
            "setSignatureKeyIdentifier" to "(Lorg/apache/xml/security/stax/securityToken/SecurityTokenConstants\$KeyIdentifier;)V",
        )) rule(PROPERTIES, method, descriptor, ProcedureRole.CONFIGURATION, CryptoService.OTHER,
            effect = CallEffect(ReceiverEffect.PRESERVE)) { specification() }
        for (method in listOf("addSignaturePart", "addEncryptionPart"))
            rule(PROPERTIES, method, "(L$PART;)V", ProcedureRole.CONFIGURATION, CryptoService.OTHER,
                effect = if (method == "addSignaturePart") CallEffect(ReceiverEffect.APPEND, configurationSlot = SIGNATURE_PARTS,
                    borrowedArguments = setOf(0), capturedArguments = setOf(0)) else CallEffect(ReceiverEffect.PRESERVE)) { call ->
                specification(listOf(call.parameter(0, ParameterRole.PARAMETER_OBJECT)))
            }

        for ((method, engine, mode) in listOf(Triple("getOutboundXMLSec", OUTBOUND, "outbound"),
            Triple("getInboundWSSec", INBOUND, "inbound"))) {
            // XMLSec copies scalar settings but retains the action list and individual SecurePart objects.
            rule(XMLSEC, method, "(L$PROPERTIES;)L$engine;", ProcedureRole.FACTORY, CryptoService.OTHER,
                effect = if (engine == OUTBOUND) CallEffect(ReceiverEffect.NONE, borrowedArguments = setOf(0),
                    resultProvenance = ResultProvenance(arguments = setOf(0))) else
                    CallEffect(ReceiverEffect.NONE, freshResult = true)) { call ->
                receiverProcedure(listOf(call.parameter(0, ParameterRole.PARAMETER_OBJECT), direction(mode)))
            }
            rule(engine, "<init>", "(L$PROPERTIES;)V", ProcedureRole.FACTORY, CryptoService.OTHER,
                effect = if (engine == OUTBOUND) CallEffect(ReceiverEffect.INITIALIZE,
                    borrowedArguments = setOf(0), capturedArguments = setOf(0)) else CallEffect(ReceiverEffect.INITIALIZE)) { call ->
                receiverProcedure(listOf(call.parameter(0, ParameterRole.PARAMETER_OBJECT), direction(mode)))
            }
        }
        for (output in listOf("java/io/OutputStream", "javax/xml/stream/XMLStreamWriter"))
            for (listener in listOf("", "L$LISTENER;"))
                rule(OUTBOUND, "processOutMessage", "(L$output;Ljava/lang/String;$listener)Ljavax/xml/stream/XMLStreamWriter;",
                    ProcedureRole.OPERATION, CryptoService.OTHER,
                    effect = CallEffect(ReceiverEffect.PRESERVE, snapshotRetainedInputs = true)) {
                    receiverProcedure(listOf(direction("outbound")))
                }
        for (suffix in listOf("", "Ljava/util/List;L$LISTENER;"))
            rule(INBOUND, "processInMessage", "(Ljavax/xml/stream/XMLStreamReader;$suffix)Ljavax/xml/stream/XMLStreamReader;",
                ProcedureRole.OPERATION, CryptoService.OTHER) { receiverProcedure(listOf(direction("inbound"))) }
    }

    override fun correlate(finding: CryptoFinding, sources: CreationSourceLookup): CryptoFinding {
        val invocation = finding.occurrence.invocation
        if (invocation.match.declaration.owner != OUTBOUND || invocation.invoked.name != "processOutMessage") return finding
        val engines = sources.resolve(finding, invocation.receiverState)
        val factory = engines.findings.singleOrNull()?.takeIf {
            val declaration = it.occurrence.invocation.match.declaration
            (declaration.owner == XMLSEC && declaration.name == "getOutboundXMLSec") ||
                (declaration.owner == OUTBOUND && declaration.name == "<init>")
        } ?: return finding
        val initialProperties = factory.argumentState(0)?.definiteCandidate() ?: return finding
        // The facade copies settings; a direct constructor retains the original properties object.
        val copied = factory.occurrence.invocation.invoked.name == "getOutboundXMLSec"
        val retained = invocation.receiverState?.retainedInputs.orEmpty()
        val properties = if (copied) initialProperties else retained.singleOrNull {
            it.identity == initialProperties.identity && !it.invalidated && !it.repeated
        } ?: return finding
        val propertiesConsumer = if (copied) factory else finding
        val actions = properties.additions(ACTIONS) ?: return finding
        val signing = actions.any { call ->
            val action = sources.reaching(propertiesConsumer, call)
            !action.hasUnknownAlternative && action.findings.all {
                it.procedure.parameters.singleOrNull()?.evidence == ArgumentEvidence.Known(MetadataValue.Text("SIGNATURE"))
            }
        }
        if (!signing) return finding

        val signature = sources.reaching(propertiesConsumer, properties.configuration["signatureAlgorithm"])
        val algorithm = algorithmsFrom(signature.findings, engines.hasUnknownAlternative || signature.hasUnknownAlternative)
        val paths = signature.findings.mapTo(linkedSetOf()) { ConfigurationPath(it.id, listOf(factory.id)) }
        val defaultDigest = sources.reaching(propertiesConsumer, properties.configuration["signatureDigestAlgorithm"])
        val parts = if (engines.hasUnknownAlternative) null else properties.additions(SIGNATURE_PARTS)
            ?.takeIf { it.isNotEmpty() }?.mapIndexed { index, calls ->
                val partsAtIndex = sources.reaching(propertiesConsumer, calls)
                val digests = partsAtIndex.findings.map { addPart ->
                    val binding = addPart.argumentState(0)?.definiteCandidate()
                    val state = retained.singleOrNull { it.identity == binding?.identity && !it.invalidated && !it.repeated }
                    partDigests(sources, addPart, finding, state, defaultDigest, factory.id)
                }
                digestEvidence(index, digests.flatMap { it.paths }, partsAtIndex.hasUnknownAlternative || digests.any { it.incomplete })
            }
        return finding.copy(procedure = finding.procedure.copy(algorithm = algorithm,
            algorithmSource = if (paths.isEmpty()) finding.procedure.algorithmSource else AlgorithmSource.Configuration(paths),
            referenceDigests = parts))
    }

    private fun partDigests(sources: CreationSourceLookup, addPart: CryptoFinding, operation: CryptoFinding,
                            state: ObjectStateCandidate?, default: CreationSources, factoryId: String): DigestCandidates {
        if (state == null) return DigestCandidates(emptyList(), true)
        val setting = state.configuration[PART_DIGEST]
        val via = listOf(addPart.id, factoryId)
        val overrides = setting?.let { sources.reaching(operation, it.copy(mayBeAbsent = false)) }
        val overridePaths = overrides?.findings.orEmpty().map { it to ConfigurationPath(it.id, via) }
        if (setting?.mayBeAbsent == false) return DigestCandidates(overridePaths, overrides?.hasUnknownAlternative == true)

        val constructors = sources.resolve(addPart, addPart.argumentState(0))
        val explicit = constructors.findings.filter { it.service == CryptoService.DIGEST }
        val inherits = constructors.findings.size != explicit.size
        val defaultPaths = if (inherits) default.findings.map { it to ConfigurationPath(it.id, via) } else emptyList()
        return DigestCandidates(overridePaths + explicit.map { it to ConfigurationPath(it.id, via) } + defaultPaths,
            constructors.hasUnknownAlternative || overrides?.hasUnknownAlternative == true || (inherits && default.hasUnknownAlternative))
    }

    private data class DigestCandidates(val paths: List<Pair<CryptoFinding, ConfigurationPath>>, val incomplete: Boolean)

    private fun CryptoFinding.argumentState(index: Int) = occurrence.invocation.arguments.getOrNull(index)?.objectState
}
