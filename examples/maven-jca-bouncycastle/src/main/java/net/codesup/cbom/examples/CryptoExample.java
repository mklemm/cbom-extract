package net.codesup.cbom.examples;

import org.apache.commons.codec.digest.DigestUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/** Optional runnable demo. CBOM generation itself never executes this main method. */
public final class CryptoExample {
    private CryptoExample() { }

    public static void main(String[] args) throws Exception {
        byte[] message = "Public CBOM demonstration input".getBytes(StandardCharsets.UTF_8);
        contextualDemo(message, args);
        phase9Demo(message);
    }

    /** Declared contextual entrypoint. The rest of the application still has baseline findings. */
    public static void contextualDemo(byte[] message, String[] args) throws Exception {
        // Runtime choice remains opaque to the bytecode scanner. The lambda is intentionally
        // outside its exact allocation model, unlike the explicit strategy classes.
        boolean choose = args.length == 0;
        InterproceduralExamples.DigestStrategy external = () -> "SHA-512";
        System.out.println("Allocation-derived digest length: " + InterproceduralExamples.allocatedDigest(message).length);
        System.out.println("Alternative digest length: " + InterproceduralExamples.alternativeDigest(choose, message).length);
        System.out.println("Partial dispatch digest length: " + InterproceduralExamples.partialDigest(choose, external, message).length);
        System.out.println("Recursive digest length: " + InterproceduralExamples.recursiveDigest(message).length);
        System.out.println("Configured key algorithm: " + InterproceduralExamples.configuredKey());
        System.out.println("Alternative configured key algorithm: " + InterproceduralExamples.alternativeConfiguredKey(choose));
        System.out.println("Recursively configured key algorithm: " + InterproceduralExamples.recursiveConfiguredKey());

        byte[] jcaDigest = JcaExamples.sha256(message);
        byte[] bcDigest = BouncyCastleExamples.sha256(message);
        System.out.println("JCA and Bouncy Castle SHA-256 agree: " + MessageDigest.isEqual(jcaDigest, bcDigest));
        System.out.println("AES-GCM round trip: " + JcaExamples.aesGcmRoundTrip(message));
        System.out.println("RSA signature verified: " + JcaExamples.rsaSignAndVerify(message));
        System.out.println("Contextual SHA-384 digest length: " + JcaExamples.sha384ViaHelper(message).length);
        System.out.println("Contextual SHA-512 digest length: " + JcaExamples.sha512ViaHelper(message).length);
        // Santuario brings Commons Codec onto the classpath as a transitive dependency.
        System.out.println("Transitive Commons Codec SHA3-224 digest length: " + DigestUtils.sha3_224(message).length);
        System.out.println("BC SHA3-256 digest length: " + BouncyCastleExamples.sha3_256(message).length);
        System.out.println("BC HMAC length: " + BouncyCastleExamples.hmacSha256(message).length);
        System.out.println("RSA from properties file: " + ExternalConfigurationExamples.rsaFromPropertiesFile().getPublic().getAlgorithm());
        System.out.println("BC SHA3 configured by system property length: " + ExternalConfigurationExamples.sha3FromSystemProperty(message).length);
    }

    /** Phase 9 library examples remain ordinary physical-reference scan roots. */
    public static void phase9Demo(byte[] message) throws Exception {
        System.out.println("JSSE local handshake status: " + JsseExamples.configureTls());
        System.out.println("JSSE configured named groups: " + JsseExamples.additionalTlsParameters().getNamedGroups().length);
        System.out.println("ML-KEM round trip: " + PqcExamples.mlKemRoundTrip());
        System.out.println("ML-DSA signature verified: " + PqcExamples.mlDsaSignAndVerify(message));
        System.out.println("SLH-DSA signature verified: " + PqcExamples.slhDsaSignAndVerify(message));
        System.out.println("JCA BC ML-KEM key algorithm: " + PqcExamples.jcaMlKemKeyGeneration());
        System.out.println("Tink typed AEAD round trip: " + TinkExamples.typedAeadRoundTrip(message));
        System.out.println("Tink named AEAD round trip: " + TinkExamples.namedAeadRoundTrip(message));
        System.out.println("Santuario XML signature verified: " + SantuarioExamples.signAndVerify("Public example"));
        System.out.println("Santuario XML encryption round trip: " + SantuarioExamples.encryptionRoundTrip("Public example"));
        System.out.println("Santuario StAX XML signature verified: " + StaxXmlSecurityExamples.signAndVerify("Public example"));
        System.out.println("Santuario StAX XML encryption round trip: " + StaxXmlSecurityExamples.encryptionRoundTrip("Public example"));
        System.out.println("JDK XML signature verified: " + JdkXmlSignatureExamples.signAndVerify("Public example"));
        System.out.println("Nimbus JWS verified: " + JoseExamples.nimbusSignature(message));
        System.out.println("Nimbus JWE round trip: " + JoseExamples.nimbusEncryption(message));
        System.out.println("JJWT JWS verified: " + JoseExamples.jjwtSignature());
        System.out.println("JJWT JWE round trip: " + JoseExamples.jjwtEncryption(message));

    }
}
