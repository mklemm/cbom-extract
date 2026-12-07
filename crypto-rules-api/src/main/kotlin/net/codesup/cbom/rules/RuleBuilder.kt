package net.codesup.cbom.rules

import net.codesup.cbom.analysis.*
import net.codesup.cbom.model.*

/** Small typed DSL; declaring an extra rule never requires changes to scanner or ASM code. */
class RuleBuilder(private val documentationFor: (String) -> String,
                  private val effectFor: (MethodSignature, ProcedureRole) -> CallEffect = { _, _ -> CallEffect.UNKNOWN }) {
    private val rules = mutableListOf<CryptoRule>()

    fun rule(owner: String, name: String, descriptor: String, role: ProcedureRole, service: CryptoService,
             invokedOwner: String? = null, effect: CallEffect? = null,
             normalize: (Invocation) -> ProcedureNormalization) {
        val signature = MethodSignature(owner, name, descriptor)
        val id = "$signature${invokedOwner?.let { "@$it" }.orEmpty()}"
        rules += CryptoRule(id, signature, role, service, documentationFor(owner), invokedOwner,
            effect ?: effectFor(signature, role), normalize)
    }

    fun build(): List<CryptoRule> = rules.toList()
}

fun cryptoRules(documentationFor: (String) -> String,
                effectFor: (MethodSignature, ProcedureRole) -> CallEffect = { _, _ -> CallEffect.UNKNOWN },
                configure: RuleBuilder.() -> Unit): List<CryptoRule> =
    RuleBuilder(documentationFor, effectFor).apply(configure).build()

/** Opt-in for the curated JCA and lightweight BC declarations, not arbitrary extension rules. */
fun standardReceiverEffect(signature: MethodSignature, role: ProcedureRole): CallEffect = when {
    signature.name == "<init>" && role in setOf(ProcedureRole.FACTORY, ProcedureRole.PARAMETER_SPECIFICATION) ->
        CallEffect(ReceiverEffect.INITIALIZE)
    role == ProcedureRole.FACTORY && signature.name in setOf("getInstance", "getInstanceStrong", "newInstance") ->
        CallEffect(ReceiverEffect.NONE, freshResult = true)
    // A conservative shared slot: do not assume that one kind of reconfiguration preserves
    // another (e.g. provider-specific Signature parameters across a subsequent initSign).
    role == ProcedureRole.CONFIGURATION -> CallEffect(ReceiverEffect.CONFIGURE, configurationSlot = "initialization")
    role == ProcedureRole.OPERATION -> CallEffect(ReceiverEffect.PRESERVE)
    else -> CallEffect.UNKNOWN
}
