package net.codesup.cbom.fixture

import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.KeyGenerator

object KotlinCryptoFixture {
    fun calculateDigest(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-384").digest(data)

    fun macFactory(): Mac = Mac.getInstance("HmacSHA256")

    fun computedKotlinSize(): KeyGenerator {
        var keySize = 128
        keySize += 128
        val generator = KeyGenerator.getInstance("AES")
        generator.init(keySize)
        return generator
    }

    fun computedKotlinAlgorithm(): Mac {
        var digestBits = 128
        digestBits *= 2
        val algorithm = "HmacSHA$digestBits"
        return Mac.getInstance(algorithm)
    }
}
