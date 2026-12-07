package net.codesup.cbom.examples;

import javax.crypto.KeyGenerator;
import java.security.MessageDigest;

/** Phase 10: concrete and alternative dispatch, an opaque external strategy, and recursion. */
public final class InterproceduralExamples {
    private InterproceduralExamples() { }

    public interface DigestStrategy { String algorithm(); }
    public static class Sha256 implements DigestStrategy {
        public String algorithm() { return "SHA-256"; }
    }
    public static class Sha384 implements DigestStrategy {
        public String algorithm() { return "SHA-384"; }
    }
    private static DigestStrategy allocatedStrategy() { return new Sha256(); }

    public static byte[] allocatedDigest(byte[] message) throws Exception {
        DigestStrategy strategy = allocatedStrategy();
        return MessageDigest.getInstance(strategy.algorithm()).digest(message);
    }
    public static byte[] alternativeDigest(boolean choose, byte[] message) throws Exception {
        DigestStrategy strategy = choose ? new Sha256() : new Sha384();
        return MessageDigest.getInstance(strategy.algorithm()).digest(message);
    }
    public static byte[] partialDigest(boolean choose, DigestStrategy supplied, byte[] message) throws Exception {
        DigestStrategy strategy = choose ? new Sha256() : supplied;
        return MessageDigest.getInstance(strategy.algorithm()).digest(message);
    }

    private static MessageDigest recursiveFactory(String algorithm, int remaining) throws Exception {
        if (remaining == 0) return MessageDigest.getInstance(algorithm);
        return recursiveFactory(algorithm, remaining - 1);
    }
    public static byte[] recursiveDigest(byte[] message) throws Exception {
        return recursiveFactory("SHA-512", 2).digest(message);
    }

    public interface KeyConfiguration { void configure(KeyGenerator generator, int bits); }
    public static class RequestedConfiguration implements KeyConfiguration {
        public void configure(KeyGenerator generator, int bits) { generator.init(bits); }
    }
    public static class FixedConfiguration implements KeyConfiguration {
        public void configure(KeyGenerator generator, int bits) { generator.init(256); }
    }
    public static String configuredKey() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        KeyConfiguration configuration = new RequestedConfiguration();
        configuration.configure(generator, 192);
        return generator.generateKey().getAlgorithm();
    }
    public static String alternativeConfiguredKey(boolean choose) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        KeyConfiguration configuration = choose ? new RequestedConfiguration() : new FixedConfiguration();
        configuration.configure(generator, 192);
        return generator.generateKey().getAlgorithm();
    }
    private static void configureRecursively(KeyGenerator generator, int remaining, int bits) {
        if (remaining == 0) { generator.init(bits); return; }
        configureRecursively(generator, remaining - 1, bits);
    }
    public static String recursiveConfiguredKey() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        configureRecursively(generator, 2, 256);
        return generator.generateKey().getAlgorithm();
    }
}
