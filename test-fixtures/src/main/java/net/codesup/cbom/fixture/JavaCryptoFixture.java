package net.codesup.cbom.fixture;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.KeyGenerationParameters;
import org.bouncycastle.crypto.digests.SHA256Digest;
import net.codesup.cbom.fixture.extension.ExtraApi;
import net.codesup.cbom.fixture.extension.PublicBase;
import net.codesup.cbom.fixture.extension.PublicContract;

/** Compiled inputs only; these methods must not be executed by the scanner. */
public final class JavaCryptoFixture {
    static {
        if (System.getProperty("cbom.fixture.allowInitialization") == null) {
            throw new AssertionError("Fixture must not be initialized during scanning");
        }
    }

    public static void directCalls(byte[] dummyData) throws Exception {
        MessageDigest.getInstance("SHA-256").digest(dummyData);
        Cipher.getInstance("AES/GCM/NoPadding", "BC");
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        new SecretKeySpec(new byte[] { 1, 2, 3 }, "AES");
        SHA256Digest digest = new SHA256Digest();
        digest.update(dummyData, 0, dummyData.length);
        digest.getDigestSize();
        new KeyGenerationParameters(new SecureRandom(), 256);
    }

    public static void branchCalls(boolean choice, String external) throws Exception {
        String literal = "SHA-384";
        MessageDigest.getInstance(literal);
        MessageDigest.getInstance(choice ? "SHA-1" : "SHA-256");
        MessageDigest.getInstance(choice ? "SHA-256" : external);
        MessageDigest.getInstance(external);
        MessageDigest.getInstance("NOT_A_REAL_SECRET_DO_NOT_EXPORT");
    }

    public static void additionalApi(long value) {
        ExtraApi.configure("MODE_A", 17, value);
        ExtraApi.configure("UNAPPROVED_FIXTURE_VALUE", 42, value);
        ExtraApi.configure("MODE_A");
        Unrelated.getInstance("SHA-256");
    }

    public static void inheritedApi(ExtendedApi receiver, ExtendedContract contract) {
        receiver.publicMethod("MODE_A");
        contract.interfaceMethod(17);
    }

    public static final class ExtendedApi extends PublicBase { }

    public interface ExtendedContract extends PublicContract { }

    public static class Unrelated {
        public static void getInstance(String ignored) { }
    }
}
