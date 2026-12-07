package net.codesup.cbom.fixture.extension.context;

import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;

/** Compiled fixture only; no code is executed during analysis. */
public final class ContextualClients {
    public static void independentDigests() throws Exception {
        MessageDigest first = ContextualHelpers.digestFor("SHA-256");
        MessageDigest second = ContextualHelpers.digestFor("SHA-384");
        first.digest();
        second.digest();
    }

    public static void returnedAlgorithm() throws Exception {
        MessageDigest.getInstance(ContextualHelpers.algorithmName()).digest();
    }

    public static void contextualFinalInstance() throws Exception {
        ContextualHelpers helper = new ContextualHelpers();
        MessageDigest.getInstance(helper.instanceAlgorithm("SHA")).digest();
    }

    public static void contextualWideArgument() throws Exception {
        KeyPairGenerator generator = ContextualHelpers.createGenerator("RSA");
        ContextualHelpers.configure(generator, ContextualHelpers.wideSize(1024L, 3));
        generator.generateKeyPair();
    }

    public static void generatorFlow() throws Exception {
        KeyPairGenerator first = ContextualHelpers.createGenerator("RSA");
        KeyPairGenerator second = ContextualHelpers.createGenerator("RSA");
        KeyPairGenerator alias = ContextualHelpers.alias(first);
        ContextualHelpers.configure(alias, ContextualHelpers.doubleSize(1536));
        ContextualHelpers.configure(second, 2048);
        first.generateKeyPair();
        second.generateKeyPair();
        ContextualHelpers.configure(first, 4096);
        first.generateKeyPair();
    }

    public static void contextualSpec(Key key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = ContextualHelpers.parameterSpec(128, iv);
        ContextualHelpers.configureCipher(cipher, key, spec);
        cipher.doFinal();
    }

    public static void contextualAlternative(boolean choose) throws Exception {
        ContextualHelpers.digestFor(choose ? "SHA-256" : "SHA-384").digest();
    }

    public static void contextualExternal(String algorithm) throws Exception {
        ContextualHelpers.digestFor(algorithm).digest();
    }

    public static void contextualRedacted() throws Exception {
        ContextualHelpers.digestFor("UNAPPROVED_CONTEXTUAL_FIXTURE_VALUE").digest();
    }

    public static void contextualEscape() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        ContextualHelpers.escape(generator);
        generator.generateKey();
    }

    public static void contextualOptionalConfiguration(boolean choose) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        ContextualHelpers.maybeConfigure(generator, choose);
        generator.generateKey();
    }

    public interface Configurer {
        void configure(KeyGenerator generator);
    }

    public static void contextualUnknownDispatch(Configurer strategy) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance(ContextualHelpers.passThrough("AES"));
        generator.init(128);
        strategy.configure(generator);
        generator.generateKey();
    }

    public static void contextualException(boolean shouldFail) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        try {
            ContextualHelpers.mayFail(generator, shouldFail);
        } catch (IllegalStateException ignored) { }
        generator.generateKey();
    }

    public static void contextualLoop(int count) throws Exception {
        for (int i = 0; i < count; i++) {
            MessageDigest digest = ContextualHelpers.digestFor("SHA-256");
            digest.digest();
        }
    }

    public static void contextualRecursion(int depth) throws Exception {
        ContextualHelpers.recursiveDigest("SHA-256", depth).digest();
    }

    public interface AlgorithmSource {
        String algorithm();
    }

    public static void contextualOpaqueDispatch(AlgorithmSource source) throws Exception {
        MessageDigest.getInstance(ContextualHelpers.passThrough(source.algorithm())).digest();
    }
}
