package net.codesup.cbom.examples;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;

import java.security.SecureRandom;
import java.util.Arrays;

/** Uses the Bouncy Castle lightweight API directly, not just JCA provider names. */
public final class BouncyCastleExamples {
    private static final int SHA3_BITS = 256;
    private static final int HMAC_KEY_BYTES = 32;

    private BouncyCastleExamples() { }

    public static byte[] sha256(byte[] input) {
        SHA256Digest digest = new SHA256Digest();
        digest.update(input, 0, input.length);
        byte[] result = new byte[digest.getDigestSize()];
        digest.doFinal(result, 0);
        return result;
    }

    public static byte[] sha3_256(byte[] input) {
        SHA3Digest digest = new SHA3Digest(SHA3_BITS);
        digest.update(input, 0, input.length);
        byte[] result = new byte[digest.getDigestSize()];
        digest.doFinal(result, 0);
        return result;
    }

    public static byte[] hmacSha256(byte[] input) {
        byte[] key = new byte[HMAC_KEY_BYTES];
        new SecureRandom().nextBytes(key);
        try {
            HMac mac = new HMac(new SHA256Digest());
            mac.init(new KeyParameter(key));
            mac.update(input, 0, input.length);
            byte[] result = new byte[mac.getMacSize()];
            mac.doFinal(result, 0);
            return result;
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }
}
