package net.codesup.cbom.rules.jsse

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*

/** Explicit TLS configuration. Enabled suites/protocols are not negotiated runtime results. */
object JsseRulePack : CryptoRulePack {
    private const val ROOT = "javax/net/ssl/"
    private const val DOC = "https://docs.oracle.com/en/java/javase/25/docs/api/java.base/javax/net/ssl/"
    override val info = RulePackInfo("jsse", "1.0.0", listOf(DOC,
        "https://docs.oracle.com/en/java/javase/25/docs/specs/security/standard-names.html"), listOf("JDK 25"))

    private val protocols = setOf("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "DTLSv1.0", "DTLSv1.2", "SSLv3", "SSLv2Hello")
    private val suites = setOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256")
    private val owners = listOf("SSLParameters", "SSLSocket", "SSLServerSocket", "SSLEngine")
    private data class ListRule(val method: MethodSignature, val role: ParameterRole, val approved: Set<String>)
    private val lists = buildList {
        for (type in owners) {
            val suffix = if (type == "SSLParameters") "" else "Enabled"
            add(ListRule(MethodSignature(ROOT + type, "set${suffix}Protocols", "([Ljava/lang/String;)V"), ParameterRole.PROTOCOL, protocols))
            add(ListRule(MethodSignature(ROOT + type, "set${suffix}CipherSuites", "([Ljava/lang/String;)V"), ParameterRole("cipherSuites"), suites))
        }
        add(ListRule(MethodSignature(ROOT + "SSLParameters", "setNamedGroups", "([Ljava/lang/String;)V"), ParameterRole("namedGroups"),
            setOf("x25519", "x448", "secp256r1", "secp384r1", "secp521r1", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192", "X25519MLKEM768")))
        add(ListRule(MethodSignature(ROOT + "SSLParameters", "setSignatureSchemes", "([Ljava/lang/String;)V"), ParameterRole("signatureSchemes"),
            setOf("rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512", "rsa_pkcs1_sha256", "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ed25519", "ed448")))
    }
    override val metadata = metadataRules {
        for (list in lists) texts(list.method, 0, list.approved, array = true)
        texts(MethodSignature(ROOT + "SSLParameters", "<init>", "([Ljava/lang/String;)V"), 0, suites, array = true)
        texts(MethodSignature(ROOT + "SSLParameters", "<init>", "([Ljava/lang/String;[Ljava/lang/String;)V"), 1, protocols, array = true)
        for (owner in owners) for (method in listOf("setNeedClientAuth", "setWantClientAuth"))
            integers(MethodSignature(ROOT + owner, method, "(Z)V"), 0, listOf(0, 1))
        for (owner in owners.filter { it != "SSLParameters" })
            integers(MethodSignature(ROOT + owner, "setUseClientMode", "(Z)V"), 0, listOf(0, 1))
    }

    override val rules = cryptoRules({ "$DOC${it.substringAfterLast('/')}.html" }) {
        for ((method, role, _) in lists) rule(method.owner, method.name, method.descriptor, ProcedureRole.CONFIGURATION, CryptoService.TLS,
            effect = CallEffect(ReceiverEffect.CONFIGURE, configurationSlot = role.name)) { call ->
            if (role == ParameterRole.PROTOCOL) protocolSelection(call, 0) else receiverProcedure(listOf(call.parameter(0, role)))
        }
        val parameters = ROOT + "SSLParameters"
        for (descriptor in listOf("()V", "([Ljava/lang/String;)V", "([Ljava/lang/String;[Ljava/lang/String;)V"))
            rule(parameters, "<init>", descriptor, ProcedureRole.PARAMETER_SPECIFICATION, CryptoService.TLS,
                effect = CallEffect(ReceiverEffect.INITIALIZE)) { call -> specification(buildList {
                if (call.arguments.isNotEmpty()) add(call.parameter(0, ParameterRole("cipherSuites")))
                if (call.arguments.size == 2) add(call.parameter(1, ParameterRole.PROTOCOL))
            }) }
        for (type in owners) {
            val owner = ROOT + type
            for ((method, role) in listOf("setNeedClientAuth" to "needClientAuth", "setWantClientAuth" to "wantClientAuth") +
                if (type != "SSLParameters") listOf("setUseClientMode" to "clientMode") else emptyList())
                rule(owner, method, "(Z)V", ProcedureRole.CONFIGURATION, CryptoService.TLS,
                    effect = CallEffect(ReceiverEffect.CONFIGURE, configurationSlot = if (role.endsWith("ClientAuth")) "clientAuth" else role)) { call ->
                    receiverProcedure(listOf(call.parameter(0, ParameterRole(role))))
                }
            if (type != "SSLParameters") rule(owner, "setSSLParameters", "(L$parameters;)V", ProcedureRole.CONFIGURATION, CryptoService.TLS,
                effect = CallEffect.UNKNOWN) { call ->
                receiverProcedure(listOf(call.parameter(0, ParameterRole.PARAMETER_OBJECT)))
            }
        }
        val sslContext = ROOT + "SSLContext"
        rule(sslContext, "init", "([L${ROOT}KeyManager;[L${ROOT}TrustManager;Ljava/security/SecureRandom;)V", ProcedureRole.CONFIGURATION, CryptoService.TLS,
            effect = CallEffect(ReceiverEffect.CONFIGURE, configurationSlot = "initialization")) { receiverProcedure() }
        for ((owner, name) in listOf(ROOT + "SSLSocket" to "startHandshake", ROOT + "SSLEngine" to "beginHandshake"))
            rule(owner, name, "()V", ProcedureRole.OPERATION, CryptoService.TLS,
                effect = CallEffect(ReceiverEffect.PRESERVE)) { receiverProcedure() }
        // Context-derived engine/socket protocol selection may differ at runtime. Do not copy
        // an SSLContext algorithm onto a new receiver as its negotiated protocol.
        for (descriptor in listOf("()L${ROOT}SSLEngine;", "(Ljava/lang/String;I)L${ROOT}SSLEngine;"))
            rule(sslContext, "createSSLEngine", descriptor, ProcedureRole.FACTORY, CryptoService.TLS,
                effect = CallEffect(ReceiverEffect.PRESERVE, freshResult = true, instanceFactory = true)) { receiverProcedure() }
        for ((name, descriptor) in listOf("getSocketFactory" to "()L${ROOT}SSLSocketFactory;", "getServerSocketFactory" to "()L${ROOT}SSLServerSocketFactory;"))
            rule(sslContext, name, descriptor, ProcedureRole.OPERATION, CryptoService.TLS,
                effect = CallEffect(ReceiverEffect.PRESERVE)) { receiverProcedure() }
    }

    private fun protocolSelection(call: Invocation, index: Int): ProcedureNormalization {
        val argument = call.arguments[index]
        val requested = ((argument.evidence as? ArgumentEvidence.Known)?.value as? MetadataValue.TextList)?.values
        val algorithms = requested.orEmpty().filter { it in protocols && it != "SSLv2Hello" }.mapTo(linkedSetOf(), CanonicalAlgorithms::protocol)
        val evidence = when {
            algorithms.isEmpty() -> AlgorithmEvidence.Unresolved(if (argument.evidence == ArgumentEvidence.NotDisclosed)
                UnresolvedReason.NOT_DISCLOSED else UnresolvedReason.UNKNOWN_ARGUMENT)
            requested!!.any { it !in protocols || it == "SSLv2Hello" } -> AlgorithmEvidence.Partial(algorithms, UnresolvedReason.INCOMPLETE_PARAMETERS)
            algorithms.size == 1 -> AlgorithmEvidence.Known(algorithms.single())
            else -> AlgorithmEvidence.Alternatives(algorithms)
        }
        return ProcedureNormalization(evidence, AlgorithmSource.Argument(argument), listOf(call.parameter(index, ParameterRole.PROTOCOL)))
    }
}
