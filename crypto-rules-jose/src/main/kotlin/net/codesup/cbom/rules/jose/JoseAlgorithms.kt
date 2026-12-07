package net.codesup.cbom.rules.jose

import net.codesup.cbom.model.*
import net.codesup.cbom.rules.CanonicalAlgorithms

/** RFC 7518/8037 algorithm IDs shared between separate Java APIs. */
internal object JoseAlgorithms {
    val signatures = buildMap {
        for (bits in listOf(256, 384, 512)) {
            put("HS$bits", CanonicalAlgorithms.hmac("SHA-$bits"))
            put("RS$bits", CanonicalAlgorithms.rsaPkcs1Signature("SHA-$bits"))
            put("PS$bits", CanonicalAlgorithms.rsaPss("SHA-$bits"))
            put("ES$bits", CryptoAlgorithm("ECDSA-SHA-$bits", "ECDSA", CryptoPrimitive.SIGNATURE,
                digest = "SHA-$bits", curve = "nist/P-${if (bits == 512) 521 else bits}"))
        }
        put("ES256K", CryptoAlgorithm("ECDSA-SHA-256", "ECDSA", CryptoPrimitive.SIGNATURE, digest = "SHA-256", curve = "secg/secp256k1"))
        for (name in listOf("EdDSA", "Ed25519", "Ed448")) put(name, CanonicalAlgorithms.edDsa(name))
    }
    val contentEncryption = buildMap {
        for (bits in listOf(128, 192, 256)) {
            put("A${bits}GCM", CanonicalAlgorithms.aesGcm(bits))
            put("A${bits}CBC-HS${bits * 2}", CryptoAlgorithm("AES-$bits-CBC-HMAC-SHA-${bits * 2}", "AES", CryptoPrimitive.AEAD,
                mode = "CBC", padding = "PKCS7Padding", keySizeBits = bits, digest = "SHA-${bits * 2}"))
        }
        put("XC20P", CryptoAlgorithm("XChaCha20-Poly1305", "ChaCha20", CryptoPrimitive.AEAD, keySizeBits = 256))
    }
    val keyManagement = setOf("dir", "RSA1_5", "RSA-OAEP", "RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512", "ECDH-ES", "ECDH-1PU") +
        listOf(128, 192, 256).flatMap { bits -> listOf("A${bits}KW", "A${bits}GCMKW", "ECDH-ES+A${bits}KW",
            "ECDH-1PU+A${bits}KW", "PBES2-HS${bits * 2}+A${bits}KW") }
    fun keyField(id: String) = if (id == "dir") "DIR" else id.replace('-', '_').replace('+', '_')
    fun encryptionField(id: String) = id.replace('-', '_')
}
