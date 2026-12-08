package net.codesup.cbom.examples;

import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.securityToken.SecurityTokenConstants;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.algorithms.MessageDigestAlgorithm;
import org.apache.xml.security.encryption.XMLCipher;

import javax.crypto.KeyGenerator;
import javax.xml.namespace.QName;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamReader;
import javax.xml.stream.XMLStreamWriter;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

/** Streaming security over a locally generated document and disposable keys only. */
public final class StaxXmlSecurityExamples {
    private StaxXmlSecurityExamples() { }

    public static boolean signAndVerify(String message) throws Exception {
        XMLSec.init();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair pair = generator.generateKeyPair();
        XMLSecurityProperties signing = new XMLSecurityProperties();
        signing.addAction(XMLSecurityConstants.SIGNATURE);
        signing.setSignatureAlgorithm(XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        signing.setSignatureDigestAlgorithm(MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256);
        signing.setSignatureCanonicalizationAlgorithm("http://www.w3.org/2001/10/xml-exc-c14n#");
        signing.setSignatureKey(pair.getPrivate());
        signing.setSignatureVerificationKey(pair.getPublic());
        signing.setSignatureKeyIdentifier(SecurityTokenConstants.KeyIdentifier_KeyValue);
        SecurePart part = new SecurePart(new QName("Payload"), SecurePart.Modifier.Element,
                null, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA384);
        part.setTransforms(new String[]{"http://www.w3.org/2001/10/xml-exc-c14n#"});
        signing.addSignaturePart(part);

        ByteArrayOutputStream output = new ByteArrayOutputStream();
        XMLStreamWriter writer = XMLSec.getOutboundXMLSec(signing).processOutMessage(output, "UTF-8");
        writeMessage(writer, message);

        XMLSecurityProperties verifying = new XMLSecurityProperties();
        verifying.setSignatureVerificationKey(pair.getPublic());
        XMLStreamReader reader = XMLSec.getInboundWSSec(verifying).processInMessage(localReader(output.toByteArray()));
        return message.equals(readPayload(reader));
    }

    public static boolean encryptionRoundTrip(String message) throws Exception {
        XMLSec.init();
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        KeyPairGenerator transportGenerator = KeyPairGenerator.getInstance("RSA");
        transportGenerator.initialize(3072);
        KeyPair transport = transportGenerator.generateKeyPair();
        XMLSecurityProperties encryption = new XMLSecurityProperties();
        encryption.addAction(XMLSecurityConstants.ENCRYPTION);
        encryption.setEncryptionSymAlgorithm(XMLCipher.AES_128_GCM);
        encryption.setEncryptionKey(generator.generateKey());
        encryption.setEncryptionTransportKey(transport.getPublic());
        encryption.setEncryptionKeyTransportAlgorithm(XMLSecurityConstants.NS_XMLENC11 + "rsa-oaep");
        encryption.setEncryptionKeyTransportDigestAlgorithm(MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256);
        encryption.setEncryptionKeyTransportMGFAlgorithm(XMLSecurityConstants.NS_MGF1_SHA256);
        encryption.addEncryptionPart(new SecurePart(new QName("Payload"), SecurePart.Modifier.Element));

        ByteArrayOutputStream output = new ByteArrayOutputStream();
        XMLStreamWriter writer = XMLSec.getOutboundXMLSec(encryption).processOutMessage(output, "UTF-8");
        writeMessage(writer, message);

        XMLSecurityProperties decryption = new XMLSecurityProperties();
        decryption.setDecryptionKey(transport.getPrivate());
        XMLStreamReader reader = XMLSec.getInboundWSSec(decryption).processInMessage(localReader(output.toByteArray()));
        return message.equals(readPayload(reader));
    }

    private static void writeMessage(XMLStreamWriter writer, String message) throws Exception {
        try {
            writer.writeStartDocument("UTF-8", "1.0");
            writer.writeStartElement("Envelope");
            writer.writeStartElement("Payload");
            writer.writeCharacters(message);
            writer.writeEndElement();
            writer.writeEndElement();
            writer.writeEndDocument();
        } finally {
            writer.close();
        }
    }

    private static XMLStreamReader localReader(byte[] xml) throws Exception {
        XMLInputFactory factory = XMLInputFactory.newFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        return factory.createXMLStreamReader(new ByteArrayInputStream(xml));
    }

    private static String readPayload(XMLStreamReader reader) throws Exception {
        try {
            String payload = null;
            // Consume the entire stream even after reading the payload, so deferred validation runs.
            while (reader.hasNext()) {
                if (reader.next() == XMLStreamConstants.START_ELEMENT && "Payload".equals(reader.getLocalName()))
                    payload = reader.getElementText();
            }
            return payload;
        } finally {
            reader.close();
        }
    }
}
