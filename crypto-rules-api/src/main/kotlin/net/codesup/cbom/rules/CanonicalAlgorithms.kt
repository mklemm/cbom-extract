package net.codesup.cbom.rules

import net.codesup.cbom.model.CryptoAlgorithm
import net.codesup.cbom.model.CryptoPrimitive
import java.util.Locale

/** Explicit aliases, never fuzzy matching or interpreting an arbitrary algorithm name. */
class AlgorithmAliases(entries: Map<String, CryptoAlgorithm>) {
    val identifiers: Set<String> = entries.keys.toSet()
    private val byName = entries.entries.associate { it.key.uppercase(Locale.ROOT) to it.value }
    init {
        require(entries.entries.groupBy { it.key.uppercase(Locale.ROOT) }.values.all { group -> group.map { it.value }.distinct().size == 1 })
    }
    operator fun get(identifier: String): CryptoAlgorithm? = byName[identifier.uppercase(Locale.ROOT)]
}

/** Shared procedure definitions for API rule packs. Names/families follow the CycloneDX registry
 * where applicable; digest OIDs are from the algorithm registration authority. These definitions
 * do not themselves assert usage or supply missing algorithm parameters.
 */
object CanonicalAlgorithms {
    const val REGISTRY_REFERENCE = "https://github.com/CycloneDX/specification/blob/master/schema/cryptography-defs.json"
    const val REGISTRY_SNAPSHOT_DATE = "2026-02-24"
    const val OID_REFERENCE = "https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration"

    private val hashDefinitions = buildList {
        add(CryptoAlgorithm("MD2", "MD2", CryptoPrimitive.HASH, outputSizeBits = 128))
        add(CryptoAlgorithm("MD4", "MD4", CryptoPrimitive.HASH, outputSizeBits = 128))
        add(CryptoAlgorithm("MD5", "MD5", CryptoPrimitive.HASH, outputSizeBits = 128, oid = "1.2.840.113549.2.5"))
        add(CryptoAlgorithm("SHA-1", "SHA-1", CryptoPrimitive.HASH, outputSizeBits = 160, oid = "1.3.14.3.2.26"))
        for ((bits, suffix) in listOf(224 to 4, 256 to 1, 384 to 2, 512 to 3))
            add(CryptoAlgorithm("SHA-$bits", "SHA-2", CryptoPrimitive.HASH, outputSizeBits = bits, oid = "2.16.840.1.101.3.4.2.$suffix"))
        add(CryptoAlgorithm("SHA-512/224", "SHA-2", CryptoPrimitive.HASH, outputSizeBits = 224, oid = "2.16.840.1.101.3.4.2.5"))
        add(CryptoAlgorithm("SHA-512/256", "SHA-2", CryptoPrimitive.HASH, outputSizeBits = 256, oid = "2.16.840.1.101.3.4.2.6"))
        for ((index, bits) in listOf(224, 256, 384, 512).withIndex())
            add(CryptoAlgorithm("SHA3-$bits", "SHA-3", CryptoPrimitive.HASH, outputSizeBits = bits, oid = "2.16.840.1.101.3.4.2.${index + 7}"))
        add(CryptoAlgorithm("SHAKE128", "SHA-3", CryptoPrimitive.XOF, parameterSet = "SHAKE128", oid = "2.16.840.1.101.3.4.2.11"))
        add(CryptoAlgorithm("SHAKE256", "SHA-3", CryptoPrimitive.XOF, parameterSet = "SHAKE256", oid = "2.16.840.1.101.3.4.2.12"))
        add(CryptoAlgorithm("RIPEMD-160", "RIPEMD", CryptoPrimitive.HASH, outputSizeBits = 160))
        add(CryptoAlgorithm("SM3", "SM3", CryptoPrimitive.HASH, outputSizeBits = 256))
        add(CryptoAlgorithm("Whirlpool", "Whirlpool", CryptoPrimitive.HASH, outputSizeBits = 512))
    }
    val hashes = AlgorithmAliases(buildMap {
        for (hash in hashDefinitions) {
            put(hash.name, hash)
            if (hash.name.startsWith("SHA-")) put(hash.name.replaceFirst("SHA-", "SHA"), hash)
            hash.oid?.let { put(it, hash); put("OID.$it", hash) }
        }
        put("SHA", hashDefinitions.single { it.name == "SHA-1" })
        put("RIPEMD160", hashDefinitions.single { it.name == "RIPEMD-160" })
    })
    fun hash(name: String): CryptoAlgorithm = requireNotNull(hashes[name]) { "Unknown canonical hash" }

    fun blockCipher(name: String) = CryptoAlgorithm(name, name, CryptoPrimitive.BLOCK_CIPHER)
    fun keyGeneration(name: String, family: String = name, parameterSet: String? = null) =
        CryptoAlgorithm(name, family, CryptoPrimitive.KEY_GENERATION, parameterSet = parameterSet)
    fun keyType(name: String, family: String = name, parameterSet: String? = null) =
        CryptoAlgorithm(name, family, CryptoPrimitive.KEY_TYPE, parameterSet = parameterSet)
    fun hmac(digest: String? = null) = CryptoAlgorithm(digest?.let { "HMAC-$it" } ?: "HMAC", "HMAC", CryptoPrimitive.MAC, digest = digest)
    fun pbkdf2(digest: String? = null) = CryptoAlgorithm(digest?.let { "PBKDF2-$it" } ?: "PBKDF2", "PBKDF2", CryptoPrimitive.KEY_DERIVATION, digest = digest)

    fun aesGcm(bits: Int) = CryptoAlgorithm("AES-$bits-GCM", "AES", CryptoPrimitive.AEAD,
        mode = "GCM", padding = "NoPadding", keySizeBits = bits)
    fun rsaPkcs1Signature(digest: String) = CryptoAlgorithm("RSA-PKCS1-1.5-$digest", "RSASSA-PKCS1", CryptoPrimitive.SIGNATURE,
        padding = "PKCS1-v1_5", digest = digest)
    fun rsaPss(digest: String) = CryptoAlgorithm("RSA-PSS-$digest", "RSASSA-PSS", CryptoPrimitive.SIGNATURE, padding = "PSS", digest = digest)
    fun edDsa(name: String) = CryptoAlgorithm(name, "EdDSA", CryptoPrimitive.SIGNATURE, parameterSet = name.takeIf { it != "EdDSA" })
    fun protocol(token: String) = CryptoAlgorithm(token.replace("v", " "), token.substringBefore('v'), CryptoPrimitive.PROTOCOL)
    fun pqc(name: String, family: String, primitive: CryptoPrimitive) = CryptoAlgorithm(name, family, primitive,
        parameterSet = name.takeUnless { it == family || it == "Hash$family" })

    /** Provider standard names, including BC's explicit pre-hash variants. */
    val pqcSignatures: Map<String, CryptoAlgorithm> = buildMap {
        for (family in listOf("ML-DSA", "SLH-DSA")) {
            put(family, pqc(family, family, CryptoPrimitive.SIGNATURE))
            put("HASH-$family", pqc("Hash$family", family, CryptoPrimitive.SIGNATURE))
        }
        for (bits in listOf(44, 65, 87)) {
            put("ML-DSA-$bits", pqc("ML-DSA-$bits", "ML-DSA", CryptoPrimitive.SIGNATURE))
            put("ML-DSA-$bits-WITH-SHA512", pqc("HashML-DSA-$bits-SHA-512", "ML-DSA", CryptoPrimitive.SIGNATURE))
        }
        for (digest in listOf("SHA2", "SHAKE")) for (bits in listOf(128, 192, 256)) for (variant in listOf("f", "s")) {
            val name = "SLH-DSA-$digest-$bits$variant"
            put(name.uppercase(Locale.ROOT), pqc(name, "SLH-DSA", CryptoPrimitive.SIGNATURE))
            val prehash = if (digest == "SHA2") if (bits == 128) "SHA-256" else "SHA-512" else if (bits == 128) "SHAKE128" else "SHAKE256"
            put("${name.uppercase(Locale.ROOT)}-WITH-${prehash.replace("-", "")}", pqc("Hash$name-$prehash", "SLH-DSA", CryptoPrimitive.SIGNATURE))
        }
    }

    /** A curated registry-aligned curve alias subset. Preserve the requested name separately. */
    val curveAliases: Map<String, String> = mapOf(
        "P-192" to "nist/P-192", "secp192r1" to "nist/P-192", "prime192v1" to "nist/P-192",
        "P-224" to "nist/P-224", "secp224r1" to "nist/P-224",
        "P-256" to "nist/P-256", "secp256r1" to "nist/P-256", "prime256v1" to "nist/P-256", "1.2.840.10045.3.1.7" to "nist/P-256",
        "P-384" to "nist/P-384", "secp384r1" to "nist/P-384", "1.3.132.0.34" to "nist/P-384",
        "P-521" to "nist/P-521", "secp521r1" to "nist/P-521", "1.3.132.0.35" to "nist/P-521",
        "secp256k1" to "secg/secp256k1", "1.3.132.0.10" to "secg/secp256k1",
    )
    fun curve(name: String) = curveAliases.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value
}
