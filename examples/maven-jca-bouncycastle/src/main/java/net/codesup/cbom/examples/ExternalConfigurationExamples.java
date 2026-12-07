package net.codesup.cbom.examples;

import org.bouncycastle.crypto.digests.SHA3Digest;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Properties;

/** Demonstrates parameters whose values depend on runtime configuration. */
public final class ExternalConfigurationExamples {
    private ExternalConfigurationExamples() { }

    public static KeyPair rsaFromPropertiesFile() throws GeneralSecurityException, IOException {
        Properties properties = new Properties();
        try (InputStream input = ExternalConfigurationExamples.class.getResourceAsStream("/crypto-example.properties")) {
            if (input == null) {
                throw new IOException("Missing crypto-example.properties");
            }
            properties.load(input);
        }
        int keyBits = Integer.parseInt(properties.getProperty("rsa.key.bits"));
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(keyBits);
        return generator.generateKeyPair();
    }

    public static byte[] sha3FromSystemProperty(byte[] input) {
        // The default is not necessarily the actual runtime value.
        int digestBits = Integer.parseInt(System.getProperty("cbom.example.sha3.bits", "384"));
        SHA3Digest digest = new SHA3Digest(digestBits);
        digest.update(input, 0, input.length);
        byte[] result = new byte[digest.getDigestSize()];
        digest.doFinal(result, 0);
        return result;
    }
}
