package fixture.phase10;

import java.security.MessageDigest;
import javax.crypto.KeyGenerator;

/** Binary dependency fixture: compile, never execute. */
public final class AdvancedHelpers {
    public interface Source { String algorithm(String family); }
    public static class Sha256 implements Source {
        public String algorithm(String family) { return family.concat("-256"); }
    }
    public static class Sha384 implements Source {
        public String algorithm(String family) { return family.concat("-384"); }
    }
    public static class Base implements Source {
        public String algorithm(String family) { return family.concat("-512"); }
    }
    public static class InheritedOne extends Base { }
    public static class InheritedTwo extends Base { }
    public static class SuperCall extends Base {
        public String algorithm(String family) { return super.algorithm(family); }
    }
    public interface DefaultSource {
        default String algorithm(String family) { return family.concat("-224"); }
    }
    public static class DefaultImpl implements DefaultSource { }
    public static Source returnedSource() { return new Sha256(); }
    public interface IntegerSource { int number(); }
    public static class Zero implements IntegerSource { public int number() { return 0; } }

    public interface Configurer { void configure(KeyGenerator generator, int size); }
    public static class ConfigureRequested implements Configurer {
        public void configure(KeyGenerator generator, int size) { generator.init(size); }
    }
    public static class ConfigureFixed implements Configurer {
        public void configure(KeyGenerator generator, int size) { generator.init(256); }
    }
    public static class SkipConfiguration implements Configurer {
        public void configure(KeyGenerator generator, int size) { }
    }

    public interface DigestFactory { MessageDigest create(String digest) throws Exception; }
    public static class ForwardFactory implements DigestFactory {
        public MessageDigest create(String digest) throws Exception { return MessageDigest.getInstance(digest); }
    }
    public static class OtherFactory implements DigestFactory {
        public MessageDigest create(String digest) throws Exception { return MessageDigest.getInstance("SHA-384"); }
    }
    public static class UnusedFactory implements DigestFactory {
        public MessageDigest create(String digest) throws Exception { return MessageDigest.getInstance("SHA-512"); }
    }

    public static MessageDigest recursiveDigest(String algorithm, int depth) throws Exception {
        if (depth == 0) return MessageDigest.getInstance(algorithm);
        return recursiveDigest(algorithm, depth - 1);
    }
    public static void recursiveConfiguration(KeyGenerator generator, int depth, int size) {
        if (depth == 0) { generator.init(size); return; }
        recursiveConfiguration(generator, depth - 1, size);
    }
    public static String even(int depth) { return depth == 0 ? "SHA-384" : odd(depth - 1); }
    public static String odd(int depth) { return depth == 0 ? "SHA-512" : even(depth - 1); }
    public static String bySwitch(int selected) {
        switch (selected) {
            case 1: return "SHA-256";
            case 2: return "SHA-384";
            case 3: return "SHA-224";
            default: return "SHA-512";
        }
    }
    public static String byLookup(int selected) {
        switch (selected) {
            case 1: return "SHA-256";
            case 100: return "SHA-384";
            default: return "SHA-512";
        }
    }
    public static String configuredBranch(int selected) { return selected == 0 ? "SHA-256" : "SHA-384"; }
    public static void unusedCapability() throws Exception { MessageDigest.getInstance("MD5").digest(); }
}
