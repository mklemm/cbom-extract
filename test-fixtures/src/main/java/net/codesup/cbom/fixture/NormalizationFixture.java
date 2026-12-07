package net.codesup.cbom.fixture;

import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.net.ssl.SSLContext;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHA512tDigest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;

/** Binary-only normalization fixture; never executed as part of scanning. */
public final class NormalizationFixture {
    public static void aliases(boolean choose) throws Exception {
        MessageDigest.getInstance("SHA256");
        MessageDigest.getInstance("sha-256");
        MessageDigest.getInstance("2.16.840.1.101.3.4.2.1");
        MessageDigest.getInstance(choose ? "SHA-256" : "SHA256");
        new SHA256Digest();
    }

    public static void partialAlternative(boolean choose) throws Exception {
        MessageDigest.getInstance(choose ? "SHA-256" : "CUSTOM-TEST-HASH");
    }

    public static void procedureTypes() throws Exception {
        Cipher.getInstance("AES");
        Cipher.getInstance("AES/GCM/NoPadding", "BC");
        Cipher.getInstance("AES/CBC/PKCS5Padding");
        Cipher.getInstance("RSA/ECB/PKCS1Padding");
        Signature.getInstance("SHA256withRSA");
        Mac.getInstance("HmacSHA256");
        KeyAgreement.getInstance("DiffieHellman");
        KeyPairGenerator.getInstance("RSA");
        KeyFactory.getInstance("RSA");
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        SecureRandom.getInstance("DRBG");
        SSLContext.getInstance("TLSv1.3");
    }

    public static void jcaParameterSpecifications() {
        new ECGenParameterSpec("prime256v1");
        new GCMParameterSpec(128, new byte[0]);
    }

    public static void fixedKeyTransformation() throws Exception {
        Cipher.getInstance("AES_128/GCM/NoPadding");
    }

    public static void unusualKeySize() throws Exception {
        KeyPairGenerator.getInstance("RSA").initialize(1536);
    }

    public static void lightweight() {
        int digestBits = 128;
        digestBits *= 2;
        new SHA3Digest(digestBits);
        new SHA512tDigest(224);
        new SHAKEDigest(128);
        new HMac(new SHA256Digest());
        GCMBlockCipher.newInstance(AESEngine.newInstance());
        new RSAKeyGenerationParameters(null, null, 3072, 100);
        new AEADParameters(null, 128, new byte[0]);
    }
}
