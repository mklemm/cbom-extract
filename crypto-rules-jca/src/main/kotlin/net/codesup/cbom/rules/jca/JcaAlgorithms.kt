package net.codesup.cbom.rules.jca

import net.codesup.cbom.model.*
import net.codesup.cbom.analysis.FieldSignature
import net.codesup.cbom.rules.AlgorithmAliases
import net.codesup.cbom.rules.CanonicalAlgorithms
import net.codesup.cbom.rules.apiSymbol

/** API-specific names mapped to shared procedure identities, based on the JCA standard names. */
internal object JcaAlgorithms {
    val digests = CanonicalAlgorithms.hashes

    val ciphers = AlgorithmAliases(buildMap {
        for (name in listOf("AES", "DES", "3DES", "Blowfish", "CAMELLIA", "SM4", "ARIA"))
            put(name, CanonicalAlgorithms.blockCipher(name))
        put("DESede", getValue("3DES")); put("TripleDES", getValue("3DES"))
        put("RSA", CryptoAlgorithm("RSA", "RSA", CryptoPrimitive.ASYMMETRIC_CIPHER))
        put("ChaCha20", CryptoAlgorithm("ChaCha20", "ChaCha20", CryptoPrimitive.STREAM_CIPHER))
        put("ChaCha20-Poly1305", CryptoAlgorithm("ChaCha20-Poly1305", "ChaCha20", CryptoPrimitive.AEAD))

        fun transformation(token: String, family: String, mode: String, padding: String) {
            val authenticated = mode == "GCM" || mode == "CCM"
            val name = if (authenticated && padding == "NoPadding") "$family-$mode" else "$family-$mode-$padding"
            put(token, CryptoAlgorithm(name, family, if (authenticated) CryptoPrimitive.AEAD else CryptoPrimitive.BLOCK_CIPHER,
                mode = mode, padding = padding))
        }
        for (mode in listOf("ECB", "CBC", "CTR", "CFB", "OFB")) {
            transformation("AES/$mode/NoPadding", "AES", mode, "NoPadding")
            if (mode == "ECB" || mode == "CBC") {
                transformation("AES/$mode/PKCS5Padding", "AES", mode, "PKCS5Padding")
                transformation("AES/$mode/PKCS7Padding", "AES", mode, "PKCS7Padding")
            }
        }
        transformation("AES/GCM/NoPadding", "AES", "GCM", "NoPadding")
        transformation("AES/CCM/NoPadding", "AES", "CCM", "NoPadding")
        for (size in listOf(128, 192, 256)) for (mode in listOf("ECB", "CBC", "OFB", "CFB", "GCM")) {
            val name = if (mode == "GCM") "AES-$size-GCM" else "AES-$size-$mode-NoPadding"
            put("AES_${size}/$mode/NoPadding", CryptoAlgorithm(name, "AES",
                if (mode == "GCM") CryptoPrimitive.AEAD else CryptoPrimitive.BLOCK_CIPHER,
                mode = mode, padding = "NoPadding", keySizeBits = size))
        }
        for (family in listOf("DES", "DESede")) for (mode in listOf("ECB", "CBC")) for (padding in listOf("NoPadding", "PKCS5Padding"))
            transformation("$family/$mode/$padding", if (family == "DESede") "3DES" else family, mode, padding)
        put("RSA/ECB/NoPadding", CryptoAlgorithm("RSA-NoPadding", "RSA", CryptoPrimitive.ASYMMETRIC_CIPHER, padding = "NoPadding"))
        // ECB in a JCA RSA transformation is a syntactic placeholder, not a symmetric cipher mode.
        put("RSA/ECB/PKCS1Padding", CryptoAlgorithm("RSA-PKCS1-1.5", "RSAES-PKCS1", CryptoPrimitive.ASYMMETRIC_CIPHER, padding = "PKCS1-v1_5"))
        put("RSA/ECB/OAEPPadding", CryptoAlgorithm("RSA-OAEP", "RSAES-OAEP", CryptoPrimitive.ASYMMETRIC_CIPHER, padding = "OAEP"))
        for (digest in listOf("SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"))
            put("RSA/ECB/OAEPWith${digest}AndMGF1Padding", CryptoAlgorithm("RSA-OAEP-$digest-MGF1", "RSAES-OAEP",
                CryptoPrimitive.ASYMMETRIC_CIPHER, padding = "OAEP", digest = digest))
    })

    val macs = AlgorithmAliases(buildMap {
        for (digest in listOf("SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "MD5")) {
            val token = digest.replaceFirst("SHA-", "SHA")
            put("Hmac$token", CanonicalAlgorithms.hmac(digest))
        }
        put("AESCMAC", CryptoAlgorithm("CMAC-AES", "CMAC", CryptoPrimitive.MAC))
        put("Poly1305", CryptoAlgorithm("Poly1305", "Poly1305", CryptoPrimitive.MAC))
    })

    val signatures = AlgorithmAliases(buildMap {
        for (digest in listOf("SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512")) {
            val token = digest.replaceFirst("SHA-", "SHA")
            put("${token}withRSA", CryptoAlgorithm("RSA-PKCS1-1.5-$digest", "RSASSA-PKCS1", CryptoPrimitive.SIGNATURE,
                padding = "PKCS1-v1_5", digest = digest))
            for (family in listOf("ECDSA", "DSA")) put("${token}with$family", CryptoAlgorithm("$family-$digest", family,
                CryptoPrimitive.SIGNATURE, digest = digest))
        }
        for (digest in listOf("MD2", "MD5")) put("${digest}withRSA", CryptoAlgorithm("RSA-PKCS1-1.5-$digest", "RSASSA-PKCS1",
            CryptoPrimitive.SIGNATURE, padding = "PKCS1-v1_5", digest = digest))
        put("RSASSA-PSS", CryptoAlgorithm("RSA-PSS", "RSASSA-PSS", CryptoPrimitive.SIGNATURE, padding = "PSS"))
        for (name in listOf("EdDSA", "Ed25519", "Ed448")) put(name, CryptoAlgorithm(name, "EdDSA", CryptoPrimitive.SIGNATURE,
            parameterSet = name.takeIf { it != "EdDSA" }))
        putAll(CanonicalAlgorithms.pqcSignatures)
    })

    private val asymmetricNames = listOf("RSA", "DSA", "EC", "DiffieHellman", "DH", "EdDSA", "Ed25519", "Ed448", "XDH", "X25519", "X448",
        "RSASSA-PSS", "ML-KEM", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024") + CanonicalAlgorithms.pqcSignatures.keys
    private val symmetricNames = listOf("AES", "DES", "DESede", "3DES", "Blowfish", "ChaCha20", "SM4")
    private fun keyName(token: String): String = CanonicalAlgorithms.pqcSignatures[token]?.name ?: when (token) { "DH", "DiffieHellman" -> "DH"; "DESede", "3DES" -> "3DES"; else -> token }
    private fun keyFamily(token: String): String = when {
        token in setOf("Ed25519", "Ed448", "EdDSA") -> "EdDSA"
        token in setOf("X25519", "X448", "XDH") -> "XDH"
        token.startsWith("ML-KEM") -> "ML-KEM"
        token in CanonicalAlgorithms.pqcSignatures -> CanonicalAlgorithms.pqcSignatures.getValue(token).family
        else -> keyName(token)
    }
    private fun parameterSet(token: String): String? = CanonicalAlgorithms.pqcSignatures[token]?.parameterSet ?: token.takeIf {
        it in setOf("Ed25519", "Ed448", "X25519", "X448") || it.startsWith("ML-KEM-") }
    val keyPairs = AlgorithmAliases(asymmetricNames.associateWith { CanonicalAlgorithms.keyGeneration(keyName(it), keyFamily(it), parameterSet(it)) })
    val keyTypes = AlgorithmAliases((asymmetricNames + symmetricNames).associateWith { CanonicalAlgorithms.keyType(keyName(it), keyFamily(it), parameterSet(it)) })

    val pqcParameterSymbols: Map<FieldSignature, String> = buildMap {
        val named = "java/security/spec/NamedParameterSpec"
        val bc = "org/bouncycastle/jcajce/spec/"
        for (bits in listOf(512, 768, 1024)) {
            put(apiSymbol(named, "ML_KEM_$bits"), "ML-KEM-$bits")
            put(apiSymbol(bc + "MLKEMParameterSpec", "ml_kem_$bits"), "ML-KEM-$bits")
        }
        for (bits in listOf(44, 65, 87)) {
            put(apiSymbol(named, "ML_DSA_$bits"), "ML-DSA-$bits")
            put(apiSymbol(bc + "MLDSAParameterSpec", "ml_dsa_$bits"), "ML-DSA-$bits")
            put(apiSymbol(bc + "MLDSAParameterSpec", "ml_dsa_${bits}_with_sha512"), CanonicalAlgorithms.pqcSignatures.getValue("ML-DSA-$bits-WITH-SHA512").name)
        }
        for ((token, algorithm) in CanonicalAlgorithms.pqcSignatures) if (token.startsWith("SLH-DSA-")) {
            put(apiSymbol(bc + "SLHDSAParameterSpec", token.lowercase(java.util.Locale.ROOT).replace('-', '_')), algorithm.name)
        }
    }
    val keyGenerators = AlgorithmAliases(buildMap {
        symmetricNames.forEach { put(it, CanonicalAlgorithms.keyGeneration(keyName(it))) }
        macs.identifiers.forEach { name -> macs[name]?.let { put(name, CanonicalAlgorithms.keyGeneration(it.name, it.family)) } }
    })
    val agreements = AlgorithmAliases(buildMap {
        val dh = CryptoAlgorithm("FFDH", "FFDH", CryptoPrimitive.KEY_AGREEMENT)
        put("DH", dh); put("DiffieHellman", dh)
        put("ECDH", CryptoAlgorithm("ECDH", "ECDH", CryptoPrimitive.KEY_AGREEMENT))
        put("XDH", CryptoAlgorithm("XDH", "ECDH", CryptoPrimitive.KEY_AGREEMENT))
        for (name in listOf("X25519", "X448")) put(name, CryptoAlgorithm(name.lowercase(), "ECDH", CryptoPrimitive.KEY_AGREEMENT, parameterSet = name))
    })
    val secretKeys = AlgorithmAliases(buildMap {
        for (name in symmetricNames) put(name, CanonicalAlgorithms.keyType(keyName(name)))
        for (digest in listOf("SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"))
            put("PBKDF2WithHmac${digest.replaceFirst("SHA-", "SHA")}", CanonicalAlgorithms.pbkdf2(digest))
    })
    val random = AlgorithmAliases(listOf("DRBG", "NativePRNG", "NativePRNGNonBlocking", "NativePRNGBlocking", "SHA1PRNG")
        .associateWith { CryptoAlgorithm(it, it, CryptoPrimitive.RANDOM_GENERATOR) })
    val protocols = AlgorithmAliases(listOf("TLS", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "DTLS", "DTLSv1.0", "DTLSv1.2", "SSL", "SSLv3")
        .associateWith { CryptoAlgorithm(it.replace("v", " "), it.substringBefore('v'), CryptoPrimitive.PROTOCOL) })
    val kem = AlgorithmAliases(listOf("DHKEM", "ML-KEM", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
        .associateWith { CryptoAlgorithm(it, if (it.startsWith("ML-KEM")) "ML-KEM" else it, CryptoPrimitive.KEY_ENCAPSULATION,
            parameterSet = it.takeIf { name -> name.startsWith("ML-KEM-") }) })

    data class Service(val kind: CryptoService, val algorithms: AlgorithmAliases, val role: ParameterRole = ParameterRole.ALGORITHM)
    val factories = linkedMapOf(
        "java/security/MessageDigest" to Service(CryptoService.DIGEST, digests),
        "java/security/Signature" to Service(CryptoService.SIGNATURE, signatures),
        "javax/crypto/Cipher" to Service(CryptoService.CIPHER, ciphers, ParameterRole.TRANSFORMATION),
        "javax/crypto/Mac" to Service(CryptoService.MAC, macs),
        "java/security/KeyPairGenerator" to Service(CryptoService.KEY_PAIR_GENERATOR, keyPairs),
        "java/security/KeyFactory" to Service(CryptoService.KEY_FACTORY, keyTypes),
        "javax/crypto/KeyGenerator" to Service(CryptoService.KEY_GENERATOR, keyGenerators),
        "javax/crypto/KeyAgreement" to Service(CryptoService.KEY_AGREEMENT, agreements),
        "javax/crypto/SecretKeyFactory" to Service(CryptoService.KEY_DERIVATION, secretKeys),
        "java/security/SecureRandom" to Service(CryptoService.RANDOM, random),
        "javax/net/ssl/SSLContext" to Service(CryptoService.TLS, protocols, ParameterRole.PROTOCOL),
        "javax/crypto/KEM" to Service(CryptoService.KEY_ENCAPSULATION, kem),
    )
}
