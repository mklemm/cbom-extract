package net.codesup.cbom.scanner

import net.codesup.cbom.rules.CryptoKnowledgeBase
import net.codesup.cbom.rules.CryptoRulePack
import net.codesup.cbom.rules.bc.BouncyCastleRulePack
import net.codesup.cbom.rules.bc.BouncyCastlePqcRulePack
import net.codesup.cbom.rules.jca.JcaRulePack
import net.codesup.cbom.rules.jsse.JsseRulePack
import net.codesup.cbom.rules.tink.TinkRulePack
import net.codesup.cbom.rules.santuario.SantuarioRulePack
import net.codesup.cbom.rules.santuario.SantuarioStaxRulePack
import net.codesup.cbom.rules.santuario.JdkXmlSignatureRulePack
import net.codesup.cbom.rules.jose.NimbusJoseRulePack
import net.codesup.cbom.rules.jose.JjwtRulePack

object StandardCryptoKnowledgeBase {
    val packs: List<CryptoRulePack> = listOf(JcaRulePack, BouncyCastleRulePack, JsseRulePack,
        BouncyCastlePqcRulePack, TinkRulePack, SantuarioRulePack, SantuarioStaxRulePack,
        JdkXmlSignatureRulePack, NimbusJoseRulePack, JjwtRulePack)
    val DEFAULT = CryptoKnowledgeBase(packs)

    fun withAdditional(vararg packs: CryptoRulePack) = CryptoKnowledgeBase(this.packs + packs)
}
