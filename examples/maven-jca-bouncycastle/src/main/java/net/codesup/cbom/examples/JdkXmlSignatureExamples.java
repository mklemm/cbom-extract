package net.codesup.cbom.examples;

import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.SignedInfo;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.parsers.DocumentBuilderFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/** JSR 105 XML signatures using only the JDK's public API and a locally generated DOM. */
public final class JdkXmlSignatureExamples {
    private JdkXmlSignatureExamples() { }

    public static boolean signAndVerify(String message) throws Exception {
        DocumentBuilderFactory documents = DocumentBuilderFactory.newInstance();
        documents.setNamespaceAware(true);
        Document doc = documents.newDocumentBuilder().newDocument();
        Element envelope = doc.createElement("Envelope");
        Element payload = doc.createElement("Payload");
        payload.setAttribute("Id", "example-payload");
        payload.setIdAttribute("Id", true);
        payload.setTextContent(message);
        envelope.appendChild(payload);
        doc.appendChild(envelope);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair pair = generator.generateKeyPair();

        XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM");
        var documentDigest = factory.newDigestMethod(DigestMethod.SHA256, null);
        var payloadDigest = factory.newDigestMethod(DigestMethod.SHA384, null);
        var transform = factory.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null);
        var documentReference = factory.newReference("", documentDigest, List.of(transform), null, null);
        var payloadReference = factory.newReference("#example-payload", payloadDigest);
        var canonicalization = factory.newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE, (C14NMethodParameterSpec) null);
        var signature = factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null);
        SignedInfo info = factory.newSignedInfo(canonicalization, signature, List.of(documentReference, payloadReference));
        XMLSignature signed = factory.newXMLSignature(info, null);
        signed.sign(new DOMSignContext(pair.getPrivate(), envelope));

        Element signatureElement = (Element) doc.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature").item(0);
        DOMValidateContext context = new DOMValidateContext(pair.getPublic(), signatureElement);
        boolean localVerification = signed.validate(context);
        // The verification algorithm is taken from the XML representation at runtime.
        XMLSignature parsed = factory.unmarshalXMLSignature(context);
        return localVerification && parsed.validate(context);
    }
}
