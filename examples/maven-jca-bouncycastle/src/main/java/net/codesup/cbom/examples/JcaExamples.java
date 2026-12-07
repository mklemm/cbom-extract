package net.codesup.cbom.examples;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Arrays;

/** Java Cryptography Architecture and Java Cryptography Extension usage examples. */
public final class JcaExamples {
    private static final String SHA_256 = "SHA-256";
    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final int AES_KEY_BITS = 256;
    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_NONCE_BYTES = 12;
    private static final int RSA_KEY_BITS = 3072;

    private JcaExamples() { }

    public static byte[] sha256(byte[] input) throws GeneralSecurityException {
        return MessageDigest.getInstance(SHA_256).digest(input);
    }

    public static boolean aesGcmRoundTrip(byte[] input) throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(AES_KEY_BITS);
        SecretKey key = generator.generateKey();

        // Fresh random nonce and key for this demonstration, never hardcoded.
        byte[] nonce = new byte[GCM_NONCE_BYTES];
        new SecureRandom().nextBytes(nonce);
        GCMParameterSpec parameters = new GCMParameterSpec(GCM_TAG_BITS, nonce);

        Cipher encryptor = Cipher.getInstance(AES_GCM);
        encryptor.init(Cipher.ENCRYPT_MODE, key, parameters);
        byte[] ciphertext = encryptor.doFinal(input);

        // Separate receiver for decryption; the same nonce is required for decryption.
        Cipher decryptor = Cipher.getInstance(AES_GCM);
        decryptor.init(Cipher.DECRYPT_MODE, key, parameters);
        return Arrays.equals(input, decryptor.doFinal(ciphertext));
    }

    public static boolean rsaSignAndVerify(byte[] input) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(RSA_KEY_BITS);
        KeyPair pair = generator.generateKeyPair();

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(input);
        byte[] signature = signer.sign();

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(pair.getPublic());
        verifier.update(input);
        return verifier.verify(signature);
    }

    // Two different contexts for the same physical factory instruction. The bytecode
    // scanner can propagate the algorithm argument and returned receiver in Stage 3.
    public static byte[] sha384ViaHelper(byte[] input) throws GeneralSecurityException {
        return createDigest("SHA-384").digest(input);
    }

    public static byte[] sha512ViaHelper(byte[] input) throws GeneralSecurityException {
        return createDigest("SHA-512").digest(input);
    }

    private static MessageDigest createDigest(String algorithm) throws GeneralSecurityException {
        return MessageDigest.getInstance(algorithm);
    }

    // Intentionally unknown to static analysis. No algorithm is invented for this call.
    public static byte[] runtimeSelectedDigest(String algorithm, byte[] input) throws GeneralSecurityException {
        return MessageDigest.getInstance(algorithm).digest(input);
    }
}
