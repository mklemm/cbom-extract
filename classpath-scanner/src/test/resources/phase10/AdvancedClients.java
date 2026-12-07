package fixture.phase10;

import java.security.MessageDigest;
import javax.crypto.KeyGenerator;
import static fixture.phase10.AdvancedHelpers.*;

/** Application fixture. All code is inspected only as bytecode. */
public final class AdvancedClients {
    public static void allocatedSingle() throws Exception {
        Source source = new Sha256();
        MessageDigest.getInstance(source.algorithm("SHA")).digest();
    }
    public static void allocatedAlternatives(boolean choose) throws Exception {
        Source source = choose ? new Sha256() : new Sha384();
        MessageDigest.getInstance(source.algorithm("SHA")).digest();
    }
    public static void unknownAlternative(boolean choose, Source external) throws Exception {
        Source source = choose ? new Sha256() : external;
        MessageDigest.getInstance(source.algorithm("SHA")).digest();
    }
    public static void unknownOnly(Source external) throws Exception {
        MessageDigest.getInstance(external.algorithm("SHA")).digest();
    }
    public static void unknownComputed(boolean choose, Source external) throws Exception {
        Source source = choose ? new Sha256() : external;
        MessageDigest.getInstance("SHA".concat(source.algorithm(""))).digest();
    }
    public static void inheritedDispatch(boolean choice) throws Exception {
        Source source = choice ? new InheritedOne() : new InheritedTwo();
        MessageDigest.getInstance(source.algorithm("SHA")).digest();
    }
    public static void defaultDispatch() throws Exception {
        DefaultSource source = new DefaultImpl();
        MessageDigest.getInstance(source.algorithm("SHA")).digest();
    }
    public static void explicitSuper() throws Exception {
        Source source = new SuperCall();
        MessageDigest.getInstance(source.algorithm("SHA")).digest();
    }
    public static void allocatedReturn() throws Exception {
        Source source = returnedSource();
        MessageDigest.getInstance(source.algorithm("SHA")).digest();
    }
    public static void stateSingle() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        Configurer configurer = new ConfigureRequested();
        configurer.configure(generator, 192);
        generator.generateKey();
    }
    public static void stateAlternatives(boolean choose) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        Configurer configurer = choose ? new ConfigureRequested() : new ConfigureFixed();
        configurer.configure(generator, 192);
        generator.generateKey();
    }
    public static void stateOptional(boolean choose) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        Configurer configurer = choose ? new ConfigureRequested() : new SkipConfiguration();
        configurer.configure(generator, 192);
        generator.generateKey();
    }
    public static void stateUnknown(boolean choose, Configurer external) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        Configurer configurer = choose ? new ConfigureRequested() : external;
        configurer.configure(generator, 192);
        generator.generateKey();
    }
    public static void factoryAlternatives(boolean choice) throws Exception {
        DigestFactory factory = choice ? new ForwardFactory() : new OtherFactory();
        factory.create("SHA-256").digest();
    }
    public static void factoryPartial(boolean choice, DigestFactory external) throws Exception {
        DigestFactory factory = choice ? new ForwardFactory() : external;
        factory.create("SHA-256").digest();
    }
    public static void shortRecursion() throws Exception {
        recursiveDigest("SHA-256", 2).digest();
    }
    public static void recursiveState() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        recursiveConfiguration(generator, 2, 256);
        generator.generateKey();
    }
    public static void mutualRecursion() throws Exception {
        MessageDigest.getInstance(even(2)).digest();
    }
    public static void unknownRecursion(int depth) throws Exception {
        recursiveDigest("SHA-256", depth).digest();
    }
    public static void selectedBranches() throws Exception {
        MessageDigest.getInstance(bySwitch(2)).digest();
        MessageDigest.getInstance(byLookup(100)).digest();
    }
    public static void conditionalBranch() throws Exception {
        int candidate = Integer.parseInt(System.getProperty("cbom.phase10.mode", "0"));
        MessageDigest.getInstance(configuredBranch(candidate)).digest();
    }
    public static void partialBranch(boolean choose, IntegerSource external) throws Exception {
        IntegerSource source = choose ? new Zero() : external;
        MessageDigest.getInstance(configuredBranch(source.number())).digest();
    }
    public static void declaredRoot() throws Exception {
        declaredHelper();
    }
    private static void declaredHelper() throws Exception {
        Source source = new Sha256();
        MessageDigest.getInstance(source.algorithm("SHA")).digest();
    }
    public static void notAnEntrypoint() throws Exception {
        new ForwardFactory().create("SHA-512").digest();
    }
    public static void partialPrivateValue(boolean choose, Source external) throws Exception {
        Source source = choose ? new Sha256() : external;
        MessageDigest.getInstance(source.algorithm("PRIVATE_UNAPPROVED_PHASE10")).digest();
    }
}
