package net.codesup.cbom.rules.santuario

import net.codesup.cbom.model.*
import net.codesup.cbom.rules.CanonicalAlgorithms

/** XML standard identifiers, shared across DOM, StAX and JSR 105 (case-sensitive URIs). */
internal object XmlAlgorithmUris {
    const val DS = "http://www.w3.org/2000/09/xmldsig#"
    const val MORE = "http://www.w3.org/2001/04/xmldsig-more#"
    const val MORE07 = "http://www.w3.org/2007/05/xmldsig-more#"
    const val MORE21 = "http://www.w3.org/2021/04/xmldsig-more#"
    const val ENC = "http://www.w3.org/2001/04/xmlenc#"
    const val ENC11 = "http://www.w3.org/2009/xmlenc11#"

    val signatures = buildMap {
        put(DS + "rsa-sha1", CanonicalAlgorithms.rsaPkcs1Signature("SHA-1"))
        put(DS + "hmac-sha1", CanonicalAlgorithms.hmac("SHA-1"))
        put(DS + "dsa-sha1", CryptoAlgorithm("DSA-SHA-1", "DSA", CryptoPrimitive.SIGNATURE, digest = "SHA-1"))
        put("http://www.w3.org/2009/xmldsig11#dsa-sha256", CryptoAlgorithm("DSA-SHA-256", "DSA", CryptoPrimitive.SIGNATURE, digest = "SHA-256"))
        put(MORE + "ecdsa-sha1", ecdsa("SHA-1"))
        put(MORE07 + "sha1-rsa-MGF1", CanonicalAlgorithms.rsaPss("SHA-1"))
        for (bits in listOf(224, 256, 384, 512)) {
            put(MORE + "rsa-sha$bits", CanonicalAlgorithms.rsaPkcs1Signature("SHA-$bits"))
            put(MORE + "ecdsa-sha$bits", ecdsa("SHA-$bits"))
            put(MORE + "hmac-sha$bits", CanonicalAlgorithms.hmac("SHA-$bits"))
            put(MORE07 + "sha$bits-rsa-MGF1", CanonicalAlgorithms.rsaPss("SHA-$bits"))
            put(MORE07 + "sha3-$bits-rsa-MGF1", CanonicalAlgorithms.rsaPss("SHA3-$bits"))
            put(MORE21 + "ecdsa-sha3-$bits", ecdsa("SHA3-$bits"))
        }
        // The generic PSS URI does not establish a digest, salt length or MGF parameters.
        put(MORE07 + "rsa-pss", CryptoAlgorithm("RSA-PSS", "RSASSA-PSS", CryptoPrimitive.SIGNATURE, padding = "PSS"))
        put(MORE21 + "eddsa-ed25519", CanonicalAlgorithms.edDsa("Ed25519"))
        put(MORE21 + "eddsa-ed448", CanonicalAlgorithms.edDsa("Ed448"))
    }

    val digests = buildMap {
        put(DS + "sha1", CanonicalAlgorithms.hash("SHA-1"))
        put(ENC + "sha256", CanonicalAlgorithms.hash("SHA-256"))
        put(MORE + "sha224", CanonicalAlgorithms.hash("SHA-224"))
        put(MORE + "sha384", CanonicalAlgorithms.hash("SHA-384"))
        put(ENC + "sha512", CanonicalAlgorithms.hash("SHA-512"))
        put(ENC + "ripemd160", CanonicalAlgorithms.hash("RIPEMD-160"))
        for (bits in listOf(224, 256, 384, 512))
            put(MORE07 + "sha3-$bits", CanonicalAlgorithms.hash("SHA3-$bits"))
    }

    val contentCiphers = buildMap {
        for (bits in listOf(128, 192, 256)) {
            put(ENC11 + "aes$bits-gcm", CanonicalAlgorithms.aesGcm(bits))
            put(ENC + "aes$bits-cbc", CryptoAlgorithm("AES-$bits-CBC", "AES", CryptoPrimitive.BLOCK_CIPHER, mode = "CBC", keySizeBits = bits))
        }
    }
    val keyTransport = buildMap {
        for (bits in listOf(128, 192, 256))
            put(ENC + "kw-aes$bits", CryptoAlgorithm("AES-$bits-KW", "AES", CryptoPrimitive.BLOCK_CIPHER, mode = "KW", keySizeBits = bits))
        put(ENC + "rsa-1_5", CryptoAlgorithm("RSA-PKCS1-1.5", "RSAES-PKCS1", CryptoPrimitive.ASYMMETRIC_CIPHER, padding = "PKCS1-v1_5"))
        // Preserve the separate digest and MGF choices rather than assuming OAEP defaults.
        for (uri in listOf(ENC + "rsa-oaep-mgf1p", ENC11 + "rsa-oaep"))
            put(uri, CryptoAlgorithm("RSA-OAEP", "RSAES-OAEP", CryptoPrimitive.ASYMMETRIC_CIPHER, padding = "OAEP"))
    }
    val ciphers = contentCiphers + keyTransport
    val mgf = listOf(1, 224, 256, 384, 512).associate { (ENC11 + "mgf1sha$it") to "MGF1-SHA-$it" }

    val canonicalization = setOf(
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
        "http://www.w3.org/2001/10/xml-exc-c14n#",
        "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
        "http://www.w3.org/2006/12/xml-c14n11",
        "http://www.w3.org/2006/12/xml-c14n11#WithComments")
    val transforms = canonicalization + setOf(DS + "enveloped-signature", DS + "base64",
        "http://www.w3.org/TR/1999/REC-xpath-19991116",
        "http://www.w3.org/2002/06/xmldsig-filter2", "http://www.w3.org/TR/1999/REC-xslt-19991116")

    private fun ecdsa(digest: String) = CryptoAlgorithm("ECDSA-$digest", "ECDSA", CryptoPrimitive.SIGNATURE, digest = digest)
}
