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
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.XMLSignContext;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.XMLValidateContext;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import java.util.List;
import java.util.function.Consumer;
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
import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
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

    public static boolean xmlDomReferences(Document doc, Key signing, Key verification, boolean choice) throws Exception {
        XMLSignature signed = new XMLSignature(doc, "PRIVATE_BASE_URI", XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        signed.addDocument("PRIVATE_DOCUMENT_URI", null, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256);
        if (choice) {
            signed.addDocument("PRIVATE_SECOND_URI", null, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA384, null, null);
        } else {
            signed.addDocument("PRIVATE_SECOND_URI", null, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA512);
        }
        signed.sign(signing);
        return signed.checkSignatureValue(verification);
    }

    private static Object xmlEscape;

    public static void xmlDomUncertain(Document doc, Key key, boolean choice) throws Exception {
        XMLSignature signed = new XMLSignature(doc, "", XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        if (choice) signed.addDocument("PRIVATE_OPTIONAL_URI");
        signed.sign(key);
        signed.checkSignatureValue(key);
    }

    public static void xmlDomEscape(Document doc, Key key, int choice) throws Exception {
        XMLSignature signed = new XMLSignature(doc, "", XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        signed.addDocument("PRIVATE_DOCUMENT_URI", null, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256);
        if (choice == 0) {
            xmlEscape = signed;
            signed.sign(key);
            signed.checkSignatureValue(key);
        } else if (choice == 1) {
            xmlEscape = signed.getSignedInfo().getElement();
            signed.sign(key);
            signed.checkSignatureValue(key);
        } else {
            xmlEscape = doc;
            signed.sign(key);
            signed.checkSignatureValue(key);
        }
    }

    public static void xmlStax(java.io.OutputStream output, javax.xml.stream.XMLStreamReader reader,
                               boolean choice, Key key) throws Exception {
        var properties = new org.apache.xml.security.stax.ext.XMLSecurityProperties();
        properties.addAction(org.apache.xml.security.stax.ext.XMLSecurityConstants.SIGNATURE);
        properties.addAction(org.apache.xml.security.stax.ext.XMLSecurityConstants.ENCRYPTION);
        properties.setSignatureAlgorithm(XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        properties.setSignatureDigestAlgorithm(MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256);
        properties.setSignatureDigestAlgorithm(choice ? MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA384 : MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA512);
        properties.setEncryptionSymAlgorithm(XMLCipher.AES_128_GCM);
        properties.setEncryptionKeyTransportAlgorithm(org.apache.xml.security.stax.ext.XMLSecurityConstants.NS_XMLENC11 + "rsa-oaep");
        properties.setEncryptionKeyTransportDigestAlgorithm(MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256);
        properties.setEncryptionKeyTransportMGFAlgorithm(org.apache.xml.security.stax.ext.XMLSecurityConstants.NS_MGF1_SHA256);
        properties.setEncryptionKey(key);
        properties.setSignatureCanonicalizationAlgorithm("http://www.w3.org/2001/10/xml-exc-c14n#");
        var part = new org.apache.xml.security.stax.ext.SecurePart(
            "PRIVATE_DOCUMENT_URI", null, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA384);
        part.setTransforms(new String[]{"http://www.w3.org/2001/10/xml-exc-c14n#"});
        properties.addSignaturePart(part);
        org.apache.xml.security.stax.ext.XMLSec.getOutboundXMLSec(properties).processOutMessage(output, "PRIVATE_OUTPUT_ENCODING");
        var incoming = new org.apache.xml.security.stax.ext.XMLSecurityProperties();
        incoming.setDecryptionKey(key);
        org.apache.xml.security.stax.ext.XMLSec.getInboundWSSec(incoming).processInMessage(reader);
    }

    public static void xmlStaxUnknown(String dynamic, boolean choice) {
        var properties = new org.apache.xml.security.stax.ext.XMLSecurityProperties();
        properties.setSignatureAlgorithm(dynamic);
        properties.setSignatureAlgorithm("PRIVATE_UNAPPROVED_XML_ALGORITHM");
        properties.setSignatureAlgorithm(choice ? XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256 : dynamic);
    }

    public static void xmlStaxMultipleParts(java.io.OutputStream output) throws Exception {
        var properties = new XMLSecurityProperties();
        properties.addAction(XMLSecurityConstants.SIGNATURE);
        properties.setSignatureAlgorithm(XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        properties.setSignatureDigestAlgorithm(MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256);
        var override = new SecurePart("PRIVATE_FIRST_SELECTOR");
        properties.addSignaturePart(override);
        properties.addSignaturePart(new SecurePart("PRIVATE_SECOND_SELECTOR"));
        var outbound = XMLSec.getOutboundXMLSec(properties);
        // The factory copies scalar settings but still shares individual SecurePart objects.
        override.setDigestMethod(MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA384);
        properties.setSignatureAlgorithm(XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA512);
        outbound.processOutMessage(output, "UTF-8");
    }

    public static void xmlStaxPartEscape(java.io.OutputStream output) throws Exception {
        var properties = new XMLSecurityProperties();
        properties.addAction(XMLSecurityConstants.SIGNATURE);
        properties.setSignatureAlgorithm(XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        var part = new SecurePart("PRIVATE_SELECTOR", null, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA384);
        properties.addSignaturePart(part);
        var outbound = XMLSec.getOutboundXMLSec(properties);
        xmlEscape = part;
        outbound.processOutMessage(output, "UTF-8");
    }

    public static void xmlStaxLiveProperties(java.io.OutputStream output, boolean overrideDigest) throws Exception {
        var properties = new XMLSecurityProperties();
        var outbound = new org.apache.xml.security.stax.ext.OutboundXMLSec(properties);
        properties.addAction(XMLSecurityConstants.SIGNATURE);
        properties.setSignatureAlgorithm(XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA512);
        properties.setSignatureDigestAlgorithm(MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256);
        var part = new SecurePart("PRIVATE_SELECTOR");
        if (overrideDigest) part.setDigestMethod(MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA384);
        properties.addSignaturePart(part);
        outbound.processOutMessage(output, "UTF-8");
    }

    public static void xmlJdk(javax.xml.crypto.dsig.XMLSignContext sign, javax.xml.crypto.dsig.XMLValidateContext validate,
                              boolean choice) throws Exception {
        var factory = javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM");
        var digest = factory.newDigestMethod(javax.xml.crypto.dsig.DigestMethod.SHA256, null);
        var signature = factory.newSignatureMethod(javax.xml.crypto.dsig.SignatureMethod.RSA_SHA256, null);
        factory.newSignatureMethod(choice ? javax.xml.crypto.dsig.SignatureMethod.RSA_SHA384 :
            javax.xml.crypto.dsig.SignatureMethod.RSA_SHA512, null);
        factory.newSignatureMethod(javax.xml.crypto.dsig.SignatureMethod.HMAC_SHA256, new javax.xml.crypto.dsig.spec.HMACParameterSpec(256));
        factory.newSignatureMethod(javax.xml.crypto.dsig.SignatureMethod.RSA_PSS, null);
        var c14n = factory.newCanonicalizationMethod(javax.xml.crypto.dsig.CanonicalizationMethod.INCLUSIVE,
            (javax.xml.crypto.dsig.spec.C14NMethodParameterSpec) null);
        var transform = factory.newTransform(javax.xml.crypto.dsig.Transform.ENVELOPED,
            (javax.xml.crypto.dsig.spec.TransformParameterSpec) null);
        var reference = factory.newReference(javax.xml.crypto.dsig.DigestMethod.SHA384, digest,
            java.util.List.of(transform), null, "PRIVATE_REFERENCE_ID");
        var info = factory.newSignedInfo(c14n, signature, java.util.List.of(reference));
        factory.newXMLSignature(info, null).sign(sign);
        factory.unmarshalXMLSignature(validate).validate(validate);
        reference.validate(validate);
    }

    public static void xmlJdkUnknown(String dynamic, boolean choice) throws Exception {
        var factory = javax.xml.crypto.dsig.XMLSignatureFactory.getInstance();
        factory.newDigestMethod(dynamic, null);
        factory.newDigestMethod("PRIVATE_UNAPPROVED_XML_ALGORITHM", null);
        factory.newSignatureMethod(choice ? javax.xml.crypto.dsig.SignatureMethod.RSA_SHA256 : dynamic, null);
    }

    public static void xmlJdkFlow(XMLSignContext sign, XMLValidateContext validate, byte[] digestValue, boolean choice)
            throws Exception {
        var factory = XMLSignatureFactory.getInstance("DOM");
        var sha256 = factory.newDigestMethod(DigestMethod.SHA256, null);
        var sha384 = factory.newDigestMethod(DigestMethod.SHA384, null);
        var first = factory.newReference("PRIVATE_DOCUMENT_URI", sha256);
        var second = factory.newReference("PRIVATE_DOCUMENT_URI", sha384, List.of(), null, null, digestValue);
        var third = factory.newReference("PRIVATE_DOCUMENT_URI", sha256);
        var method = factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null);
        var c14n = factory.newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE, (C14NMethodParameterSpec) null);
        var references = choice ? List.of(first, second, second) : List.of(first, second, third);
        var info = factory.newSignedInfo(c14n, method, references);
        var signed = factory.newXMLSignature(info, null);
        var alias = signed;
        signed.sign(sign);
        alias.validate(validate);
        alias.getSignatureValue().validate(validate);
        second.validate(validate);
        factory.unmarshalXMLSignature(validate).validate(validate);
    }

    public static void xmlJdkFlowUnknown(XMLSignContext sign, SignatureMethod external, List<Reference> references,
                                         boolean choice) throws Exception {
        var factory = XMLSignatureFactory.getInstance("DOM");
        var local = factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null);
        var signature = choice ? local : external;
        var c14n = factory.newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE, (C14NMethodParameterSpec) null);
        factory.newXMLSignature(factory.newSignedInfo(c14n, signature, references), null).sign(sign);
    }

    public static void xmlJdkFlowEscaped(XMLSignContext sign, Consumer<Object> opaque) throws Exception {
        var factory = XMLSignatureFactory.getInstance("DOM");
        var reference = factory.newReference("", factory.newDigestMethod(DigestMethod.SHA384, null));
        var method = factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null);
        var c14n = factory.newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE, (C14NMethodParameterSpec) null);
        var signed = factory.newXMLSignature(factory.newSignedInfo(c14n, method, List.of(reference)), null);
        opaque.accept(reference);
        signed.sign(sign);
    }

    public static void xmlJdkFlowViaHelper(XMLSignContext sign) throws Exception {
        localXmlSignature(XMLSignatureFactory.getInstance("DOM")).sign(sign);
    }

    private static javax.xml.crypto.dsig.XMLSignature localXmlSignature(XMLSignatureFactory factory) throws Exception {
        var method = factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null);
        var digest = factory.newDigestMethod(DigestMethod.SHA256, null);
        var first = factory.newReference("", digest);
        var c14n = factory.newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE, (C14NMethodParameterSpec) null);
        var references = xmlReferences(first);
        return factory.newXMLSignature(factory.newSignedInfo(c14n, method, references), null);
    }

    private static List<Reference> xmlReferences(Reference reference) {
        return List.of(reference);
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
