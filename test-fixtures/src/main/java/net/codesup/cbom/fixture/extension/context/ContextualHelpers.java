package net.codesup.cbom.fixture.extension.context;

import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;

/** Compiled into a separate helper JAR by the contextual analysis tests. Never executed. */
public final class ContextualHelpers {
    private static Object escaped;

    public static MessageDigest digestFor(String algorithm) throws Exception {
        return MessageDigest.getInstance(algorithm);
    }

    public static String algorithmName() {
        return "SHA-512";
    }

    public static String passThrough(String value) {
        return value;
    }

    public static KeyPairGenerator createGenerator(String algorithm) throws Exception {
        return KeyPairGenerator.getInstance(algorithm);
    }

    public static KeyPairGenerator alias(KeyPairGenerator generator) {
        return generator;
    }

    public static int doubleSize(int halfSize) {
        return halfSize * 2;
    }

    public static int wideSize(long base, int factor) {
        return (int) (base * factor);
    }

    public String instanceAlgorithm(String family) {
        return family.concat("-256");
    }

    public static void configure(KeyPairGenerator generator, int keySize) {
        generator.initialize(keySize);
    }

    public static void maybeConfigure(KeyGenerator generator, boolean shouldConfigure) {
        if (shouldConfigure) generator.init(256);
    }

    public static GCMParameterSpec parameterSpec(int tagSize, byte[] iv) {
        return new GCMParameterSpec(tagSize, iv);
    }

    public static void configureCipher(Cipher cipher, Key key, GCMParameterSpec spec) throws Exception {
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
    }

    public static void escape(KeyGenerator generator) {
        escaped = generator;
    }

    public static void mayFail(KeyGenerator generator, boolean shouldFail) {
        if (shouldFail) {
            generator.init(256);
            throw new IllegalStateException();
        }
    }

    public static MessageDigest recursiveDigest(String algorithm, int depth) throws Exception {
        return depth == 0 ? digestFor(algorithm) : recursiveDigest(algorithm, depth - 1);
    }

    /** A provided but unreferenced capability, not a usage root when this JAR is a target. */
    public static void unusedContextualCapability() throws Exception {
        MessageDigest.getInstance("MD5");
    }
}
