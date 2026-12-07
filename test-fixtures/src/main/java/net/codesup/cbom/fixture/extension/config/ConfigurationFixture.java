package net.codesup.cbom.fixture.extension.config;

import javax.crypto.KeyGenerator;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Properties;

public final class ConfigurationFixture {
    public static MessageDigest fromFile() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("/crypto.properties")) {
            properties.load(stream);
        }
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    public static KeyGenerator computedKeySize() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("/crypto.properties")) {
            properties.load(stream);
        }
        int bytes = Integer.parseInt(properties.getProperty("aes.bytes"));
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(bytes * 8);
        return generator;
    }

    public static MessageDigest relativeFile() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("relative.properties")) {
            properties.load(stream);
        }
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    public static MessageDigest classLoaderFile() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getClassLoader().getResourceAsStream("crypto.properties")) {
            properties.load(stream);
        }
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    public static MessageDigest systemResourceFile() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ClassLoader.getSystemResourceAsStream("crypto.properties")) {
            properties.load(stream);
        }
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    public static MessageDigest nonClasspathClass() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = String.class.getResourceAsStream("/crypto.properties")) {
            properties.load(stream);
        }
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    public static MessageDigest fileDefault() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("/crypto.properties")) {
            properties.load(stream);
        }
        return MessageDigest.getInstance(properties.getProperty("missing", "SHA-384"));
    }

    public static MessageDigest systemDefault() throws Exception {
        String bits = System.getProperty("cbom.fixture.hash.bits", "384");
        return MessageDigest.getInstance("SHA-" + bits);
    }

    public static MessageDigest systemExplicit() throws Exception {
        return MessageDigest.getInstance(System.getProperty("cbom.fixture.digest"));
    }

    public static MessageDigest ambientProperty() throws Exception {
        return MessageDigest.getInstance(System.getProperty("cbom.fixture.ambient"));
    }

    private static String configuredAlgorithm() {
        return System.getProperty("cbom.fixture.digest");
    }

    public static byte[] throughHelper(byte[] data) throws Exception {
        return MessageDigest.getInstance(configuredAlgorithm()).digest(data);
    }

    public static MessageDigest mutated() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("/crypto.properties")) {
            properties.load(stream);
        }
        Properties alias = properties;
        alias.setProperty("digest.name", "SHA-512");
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    private static void mutate(Properties properties) { properties.clear(); }

    public static MessageDigest escaped() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("/crypto.properties")) {
            properties.load(stream);
        }
        mutate(properties);
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    public static MessageDigest consumedStream() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("/crypto.properties")) {
            stream.read();
            properties.load(stream);
        }
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    public static MessageDigest optionalLoad(boolean enabled) throws Exception {
        Properties properties = new Properties();
        if (enabled) {
            try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("/crypto.properties")) {
                properties.load(stream);
            }
        }
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    public static MessageDigest exceptionalLoad() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("/crypto.properties")) {
            properties.load(stream);
        } catch (IOException ignored) {
            // A partially loaded properties object is not a proven configuration snapshot.
        }
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    public static MessageDigest traversal() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("/../outside.properties")) {
            properties.load(stream);
        }
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    public static MessageDigest symlinked() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("/linked.properties")) {
            properties.load(stream);
        }
        return MessageDigest.getInstance(properties.getProperty("digest.name"));
    }

    public static MessageDigest secretFile() throws Exception {
        Properties properties = new Properties();
        try (InputStream stream = ConfigurationFixture.class.getResourceAsStream("/crypto.properties")) {
            properties.load(stream);
        }
        return MessageDigest.getInstance(properties.getProperty("secret"));
    }

    public static MessageDigest secretSystem() throws Exception {
        return MessageDigest.getInstance(System.getProperty("cbom.fixture.secret"));
    }
}
