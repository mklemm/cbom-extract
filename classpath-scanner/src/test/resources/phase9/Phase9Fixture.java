package fixture.phase9;

import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import javax.crypto.SecretKey;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.signers.*;
import org.bouncycastle.crypto.kems.*;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeyTemplates;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.Parameters;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import com.google.crypto.tink.mac.PredefinedMacParameters;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.algorithms.MessageDigestAlgorithm;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.transforms.Transforms;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import com.nimbusds.jose.*;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.MacAlgorithm;

/** Compile only. None of these application methods is executed by a test. */
public final class Phase9Fixture {
    public static void tls() throws Exception {
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        SSLEngine engine = context.createSSLEngine();
        engine.setEnabledProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
        engine.setEnabledCipherSuites(new String[]{"TLS_AES_128_GCM_SHA256"});
        engine.setUseClientMode(true);
        engine.beginHandshake();
        SSLParameters parameters = new SSLParameters();
        parameters.setNamedGroups(new String[]{"x25519", "secp256r1"});
        parameters.setSignatureSchemes(new String[]{"ed25519", "rsa_pss_rsae_sha256"});
    }

    public static void tlsUnknown(SSLEngine engine, String[] dynamic) {
        engine.setEnabledProtocols(dynamic);
        engine.setEnabledProtocols(new String[]{"TLSv1.3", "PRIVATE_UNAPPROVED_PROTOCOL"});
        String[] local = new String[]{"TLSv1.2"};
        engine.setEnabledProtocols(local);
    }

    public static void pqc(SecureRandom random, boolean alternative, byte[] input, byte[] signature,
                           AsymmetricKeyParameter publicKey, MLKEMPrivateKeyParameters privateKey) throws Exception {
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_768));
        generator.generateKeyPair();
        MLDSAParameters variant = alternative ? MLDSAParameters.ml_dsa_44 : MLDSAParameters.ml_dsa_65;
        new MLDSAKeyGenerationParameters(random, variant);
        new SLHDSAKeyGenerationParameters(random, SLHDSAParameters.sha2_128s);
        new MLDSASigner().generateSignature();
        new SLHDSASigner().verifySignature(input, signature);
        new MLKEMGenerator(random).generateEncapsulated(publicKey);
        new MLKEMExtractor(privateKey).extractSecret(input);
    }

    public static void pqcUnknown(SecureRandom random, MLKEMParameters dynamic, boolean choice) {
        new MLKEMKeyGenerationParameters(random, dynamic);
        new MLKEMKeyGenerationParameters(random, choice ? MLKEMParameters.ml_kem_512 : dynamic);
    }

    public static void pqcJca() throws Exception {
        Signature.getInstance("SLH-DSA-SHA2-128S", "BC");
        Signature.getInstance("ML-DSA-65-WITH-SHA512", "BC");
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM", "BC");
        generator.initialize(MLKEMParameterSpec.ml_kem_512);
        generator.generateKeyPair();
        KeyPairGenerator signing = KeyPairGenerator.getInstance("ML-DSA-65");
        signing.initialize(NamedParameterSpec.ML_DSA_65);
        signing.generateKeyPair();
    }

    public static void tink(Aead aead, byte[] data, byte[] associatedData, boolean alternative) throws Exception {
        KeyTemplates.get("AES128_GCM");
        KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM);
        KeysetHandle.generateNew(alternative ? PredefinedAeadParameters.AES128_GCM : PredefinedAeadParameters.AES256_GCM);
        KeysetHandle.generateNew(PredefinedMacParameters.HMAC_SHA256_128BITTAG);
        aead.encrypt(data, associatedData);
    }

    public static void tinkUnknown(Parameters dynamic, String name) throws Exception {
        KeysetHandle.generateNew(dynamic);
        KeyTemplates.get(name);
        KeyTemplates.get("PRIVATE_UNAPPROVED_TEMPLATE");
    }

    public static void xml(Document doc, Element element, Key key, Transforms transforms) throws Exception {
        XMLSignature signed = new XMLSignature(doc, "PRIVATE_BASE_URI", XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        signed.addDocument("PRIVATE_DOCUMENT_URI", transforms, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256);
        signed.sign(key);
        XMLCipher cipher = XMLCipher.getInstance(XMLCipher.AES_128_GCM);
        cipher.init(XMLCipher.ENCRYPT_MODE, key);
        cipher.doFinal(doc, element);
    }

    public static void xmlUnknown(String algorithm) throws Exception {
        XMLCipher.getInstance(algorithm);
        XMLCipher.getInstance("PRIVATE_UNAPPROVED_XML_ALGORITHM");
    }

    public static void nimbus(Payload payload, JWSSigner signer, boolean alternate) throws Exception {
        JWSHeader header = new JWSHeader(JWSAlgorithm.RS256);
        new JWSHeader(alternate ? JWSAlgorithm.HS256 : JWSAlgorithm.HS512);
        new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);
        new JWSObject(header, payload).sign(signer);
    }

    public static void nimbusUnknown(JWSAlgorithm dynamic, boolean alternate) {
        new JWSHeader(dynamic);
        new JWSHeader(alternate ? JWSAlgorithm.RS256 : dynamic);
    }

    @SuppressWarnings("deprecation")
    public static void jjwt(JwtBuilder builder, JwtParser parser, SecretKey key, String token) throws Exception {
        builder.signWith(key, Jwts.SIG.HS256);
        builder.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, "PRIVATE_LEGACY_SECRET");
        builder.encryptWith(key, Jwts.KEY.A128KW, Jwts.ENC.A128GCM);
        builder.compact();
        parser.parseSignedClaims(token);
    }

    public static void jjwtUnknown(JwtBuilder builder, SecretKey key, MacAlgorithm algorithm) {
        builder.signWith(key);
        builder.signWith(key, algorithm);
    }
}
