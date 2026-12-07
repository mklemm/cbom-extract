package net.codesup.cbom.examples;

import org.apache.xml.security.Init;
import org.apache.xml.security.algorithms.MessageDigestAlgorithm;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.transforms.Transforms;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.xml.parsers.DocumentBuilderFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

/** Construct our own small DOM; never resolve or parse external XML resources. */
public final class SantuarioExamples {
    private SantuarioExamples() { }

    private static Document document(String message) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        Document doc = factory.newDocumentBuilder().newDocument();
        Element envelope = doc.createElement("Envelope");
        doc.appendChild(envelope);
        Element payload = doc.createElement("Payload");
        payload.setTextContent(message);
        envelope.appendChild(payload);
        return doc;
    }

    public static boolean signAndVerify(String message) throws Exception {
        Init.init();
        Document doc = document(message);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair pair = generator.generateKeyPair();
        XMLSignature signed = new XMLSignature(doc, "", XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        doc.getDocumentElement().appendChild(signed.getElement());
        Transforms transforms = new Transforms(doc);
        transforms.addTransform(Transforms.TRANSFORM_ENVELOPED_SIGNATURE);
        signed.addDocument("", transforms, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256);
        signed.sign(pair.getPrivate());
        return signed.checkSignatureValue(pair.getPublic());
    }

    public static boolean encryptionRoundTrip(String message) throws Exception {
        Init.init();
        Document doc = document(message);
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        SecretKey key = generator.generateKey();
        XMLCipher encryptor = XMLCipher.getInstance(XMLCipher.AES_128_GCM);
        encryptor.init(XMLCipher.ENCRYPT_MODE, key);
        encryptor.doFinal(doc, (Element) doc.getDocumentElement().getFirstChild());
        XMLCipher decryptor = XMLCipher.getInstance();
        decryptor.init(XMLCipher.DECRYPT_MODE, key);
        decryptor.doFinal(doc, (Element) doc.getDocumentElement().getFirstChild());
        return message.equals(doc.getDocumentElement().getTextContent());
    }
}
