package net.codsup.cbom.scanner

import net.codsup.cbom.rules.CryptoKnowledgeBase
import net.codsup.cbom.rules.CryptoRulePack
import net.codsup.cbom.rules.bc.BouncyCastleRulePack
import net.codsup.cbom.rules.bc.BouncyCastlePqcRulePack
import net.codsup.cbom.rules.jca.JcaRulePack
import net.codsup.cbom.rules.jsse.JsseRulePack
import net.codsup.cbom.rules.tink.TinkRulePack
import net.codsup.cbom.rules.santuario.SantuarioRulePack
import net.codsup.cbom.rules.jose.NimbusJoseRulePack
import net.codsup.cbom.rules.jose.JjwtRulePack

object StandardCryptoKnowledgeBase {
    val packs: List<CryptoRulePack> = listOf(JcaRulePack, BouncyCastleRulePack, JsseRulePack,
        BouncyCastlePqcRulePack, TinkRulePack, SantuarioRulePack, NimbusJoseRulePack, JjwtRulePack)
    val DEFAULT = CryptoKnowledgeBase(packs)

    fun withAdditional(vararg packs: CryptoRulePack) = CryptoKnowledgeBase(this.packs + packs)
}
