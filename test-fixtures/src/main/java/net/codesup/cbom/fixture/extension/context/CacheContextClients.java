package net.codesup.cbom.fixture.extension.context;

import java.security.MessageDigest;

public final class CacheContextClients {
    public static byte[] digest() throws Exception {
        MessageDigest first = CacheContextHelpers.create("SHA-256");
        return first.digest();
    }

    public static MessageDigest redacted() throws Exception {
        return CacheContextHelpers.create("UNAPPROVED_CACHE_FIXTURE_VALUE");
    }
}
