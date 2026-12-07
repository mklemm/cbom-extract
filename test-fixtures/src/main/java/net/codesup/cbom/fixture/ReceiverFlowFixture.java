package net.codesup.cbom.fixture;

import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;

/** Analyzed as bytecode only; these methods are not executed. */
public final class ReceiverFlowFixture {
    private static Object escaped;

    public static void distinctAndReconfigured() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        Object reference = rsa;
        KeyPairGenerator alias = (KeyPairGenerator) reference;
        alias.initialize(3072);
        aes.init(128);
        rsa.generateKeyPair();
        aes.generateKey();
        alias.initialize(4096);
        rsa.generateKeyPair();
    }

    public static void receiverAlternatives(boolean choose) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        MessageDigest sha384 = MessageDigest.getInstance("SHA-384");
        MessageDigest selected = choose ? sha256 : sha384;
        selected.digest();
    }

    public static void configurationAlternatives(boolean choose) throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        if (choose) rsa.initialize(2048);
        else rsa.initialize(3072);
        rsa.generateKeyPair();
    }

    public static void maybeConfigured(boolean choose) throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        if (choose) rsa.initialize(2048);
        rsa.generateKeyPair();
    }

    public static void ambiguousAlias(boolean choose) throws Exception {
        KeyGenerator first = KeyGenerator.getInstance("AES");
        KeyGenerator second = KeyGenerator.getInstance("AES");
        first.init(128);
        second.init(192);
        (choose ? first : second).init(256);
        first.generateKey();
        second.generateKey();
    }

    public static void parameterObject(Key key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        cipher.doFinal();
    }

    public static void bcParameterObject() {
        RSAKeyPairGenerator generator = new RSAKeyPairGenerator();
        RSAKeyGenerationParameters parameters = new RSAKeyGenerationParameters(null, null, 3072, 100);
        generator.init(parameters);
        generator.generateKeyPair();
    }

    public static void bcInterface(byte[] output) {
        Digest digest = new SHA3Digest(384);
        digest.doFinal(output, 0);
    }

    private static void opaque(Object object) { escaped = object; }

    public static void unknownEffect() throws Exception {
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(256);
        opaque(aes);
        aes.generateKey();
    }

    public static void fieldEscape() throws Exception {
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(256);
        escaped = aes;
        aes.generateKey();
    }

    public static void externalAlternative(boolean choose, MessageDigest external) throws Exception {
        MessageDigest local = MessageDigest.getInstance("SHA-256");
        (choose ? local : external).digest();
    }

    public static void externalOnly(MessageDigest digest) {
        digest.digest();
    }

    public static void exceptionalConfiguration(boolean choose) throws Exception {
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(128);
        try {
            if (choose) aes.init(256);
        } catch (RuntimeException ignored) {
            // A configuration call may have failed after changing receiver state.
        }
        aes.generateKey();
    }

    public static void loopAllocation(int count) throws Exception {
        for (int i = 0; i < count; i++) {
            KeyGenerator aes = KeyGenerator.getInstance("AES");
            aes.init(256);
            aes.generateKey();
        }
    }
}
