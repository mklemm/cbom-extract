package net.codesup.cbom.fixture.support;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** A support-code package packaged together with client classes for boundary configuration tests. */
public final class SupportHelper {
    public static void used() {
        try { MessageDigest.getInstance("SHA3-256"); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    public static void unused() {
        try { MessageDigest.getInstance("SHA3-512"); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
}
