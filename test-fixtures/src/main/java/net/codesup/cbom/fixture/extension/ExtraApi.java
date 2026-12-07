package net.codesup.cbom.fixture.extension;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import net.codesup.cbom.fixture.support.SupportHelper;

public final class ExtraApi {
    public static void configure(String mode, int flag, long value) { helper(); }
    public static void configure(String mode) { helper(); }

    private static void helper() {
        InternalApi.reachedCrypto();
        SupportHelper.used();
        cycleA(0);
    }

    private static void cycleA(int count) {
        if (count > 0) cycleB(count - 1);
    }

    private static void cycleB(int count) {
        if (count > 0) cycleA(count - 1);
    }

    /** This provided capability has no call path from the fixture application. */
    public static void unusedCrypto() {
        try { MessageDigest.getInstance("SHA-512"); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    public static void callInternal() {
        hidden();
        InternalApi.internalCall();
        InternalApi.PublicNested.nestedCall();
    }
    private static void hidden() { }
}

class InternalApi {
    public static void internalCall() { }

    static void reachedCrypto() {
        try {
            String algorithm = "SHA-".concat("224");
            MessageDigest.getInstance(algorithm);
        }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    public static class PublicNested {
        public static void nestedCall() { }
    }
}
