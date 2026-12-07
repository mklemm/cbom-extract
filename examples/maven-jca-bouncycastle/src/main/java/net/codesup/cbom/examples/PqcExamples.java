package net.codesup.cbom.examples;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/** Ephemeral key pairs; only verification and round-trip results leave these examples. */
public final class PqcExamples {
    private PqcExamples() { }

    public static boolean mlKemRoundTrip() throws Exception {
        SecureRandom random = new SecureRandom();
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_768));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        SecretWithEncapsulation sender = new MLKEMGenerator(random).generateEncapsulated(pair.getPublic());
        byte[] sent = sender.getSecret();
        byte[] received = new MLKEMExtractor((MLKEMPrivateKeyParameters) pair.getPrivate()).extractSecret(sender.getEncapsulation());
        try {
            return MessageDigest.isEqual(sent, received);
        } finally {
            Arrays.fill(sent, (byte) 0);
            Arrays.fill(received, (byte) 0);
            sender.destroy();
        }
    }

    public static boolean mlDsaSignAndVerify(byte[] message) throws Exception {
        MLDSAKeyPairGenerator generator = new MLDSAKeyPairGenerator();
        generator.init(new MLDSAKeyGenerationParameters(new SecureRandom(), MLDSAParameters.ml_dsa_65));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        MLDSASigner signer = new MLDSASigner();
        signer.init(true, pair.getPrivate());
        signer.update(message, 0, message.length);
        byte[] signature = signer.generateSignature();
        MLDSASigner verifier = new MLDSASigner();
        verifier.init(false, pair.getPublic());
        verifier.update(message, 0, message.length);
        return verifier.verifySignature(signature);
    }

    public static boolean slhDsaSignAndVerify(byte[] message) {
        SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();
        generator.init(new SLHDSAKeyGenerationParameters(new SecureRandom(), SLHDSAParameters.sha2_128s));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        SLHDSASigner signer = new SLHDSASigner();
        signer.init(true, pair.getPrivate());
        byte[] signature = signer.generateSignature(message);
        SLHDSASigner verifier = new SLHDSASigner();
        verifier.init(false, pair.getPublic());
        return verifier.verifySignature(message, signature);
    }

    // Explicit provider object; no global provider registration is needed.
    public static String jcaMlKemKeyGeneration() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM", new BouncyCastleProvider());
        generator.initialize(MLKEMParameterSpec.ml_kem_512);
        return generator.generateKeyPair().getPublic().getAlgorithm();
    }
}
