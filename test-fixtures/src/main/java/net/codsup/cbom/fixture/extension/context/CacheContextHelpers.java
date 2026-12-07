package net.codsup.cbom.fixture.extension.context;

import java.security.MessageDigest;

public final class CacheContextHelpers {
    public static MessageDigest create(String algorithm) throws Exception {
        return MessageDigest.getInstance(algorithm);
    }
}
