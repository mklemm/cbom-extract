package net.codesup.cbom.fixture;

import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import net.codesup.cbom.fixture.extension.ExtraConstants;

/** Metadata-only fixture: the scanner must reconstruct values without executing these methods. */
public final class ComputedCryptoFixture {
    public static void arithmeticSize() throws Exception {
        int bytes = 16;
        int keySize = (bytes * 8) << 1;
        KeyGenerator.getInstance("AES").init(keySize);
    }

    public static void longSize() throws Exception {
        long base = 1024L;
        int keySize = (int) (base * 3L);
        KeyPairGenerator.getInstance("RSA").initialize(keySize);
    }

    public static void incrementSize() throws Exception {
        int shift = 7;
        shift++;
        KeyGenerator.getInstance("AES").init(1 << shift);
    }

    public static void arrayLengthSize() throws Exception {
        int[] scratch = new int[128];
        KeyGenerator.getInstance("AES").init(scratch.length * 2);
    }

    public static void alternativeSize(boolean legacy) throws Exception {
        int base = legacy ? 128 : 192;
        int keySize = base + 64;
        KeyGenerator.getInstance("AES").init(keySize);
    }

    public static void unknownSize(boolean choice, int externalSize) throws Exception {
        int base = choice ? 128 : externalSize;
        KeyGenerator.getInstance("AES").init(base * 2);
    }

    public static void wideningLoop(int external) throws Exception {
        int candidate = 128;
        while (external > 0) {
            candidate += 64;
            external--;
        }
        KeyGenerator.getInstance("AES").init(candidate);
    }

    public static void stringComposition() throws Exception {
        String prefix = "SHA-";
        int digestBits = 128;
        digestBits *= 2;
        String algorithm = prefix.concat(String.valueOf(digestBits));
        MessageDigest.getInstance(algorithm);
    }

    public static void legacyStringComposition() throws Exception {
        int digestBits = 128;
        digestBits *= 2;
        String algorithm = "SHA-" + digestBits; // Java 8's fresh StringBuilder chain
        MessageDigest.getInstance(algorithm);
    }

    public static void mutableBuilder() throws Exception {
        StringBuilder builder = new StringBuilder();
        builder.append("SHA-");
        builder.append(256);
        MessageDigest.getInstance(builder.toString()); // intentionally outside the fresh-chain proof
    }

    public static void fieldAlgorithm() throws Exception {
        String selectedAlgorithm = ExtraConstants.NAMED_DIGEST;
        MessageDigest.getInstance(selectedAlgorithm);
    }

    public static void fieldSize() throws Exception {
        KeyPairGenerator.getInstance("RSA").initialize(ExtraConstants.NAMED_SIZE);
    }

    public static void unresolvedFields() throws Exception {
        MessageDigest.getInstance(DynamicConstants.CONFIGURED_ALGORITHM);
        MessageDigest.getInstance(DynamicConstants.MUTABLE_ALGORITHM);
    }

    public static void inlinedMode(Cipher cipher, Key key) throws Exception {
        cipher.init(Cipher.ENCRYPT_MODE, key);
    }

    public static void redactedComputed() throws Exception {
        String prefix = "NOT_A_REAL_SECRET_";
        String algorithm = prefix.concat("COMPUTED");
        MessageDigest.getInstance(algorithm);
    }

    private static final class DynamicConstants {
        static final String CONFIGURED_ALGORITHM = System.getProperty("fixture.algorithm");
        static String MUTABLE_ALGORITHM = "SHA-256";
    }
}
