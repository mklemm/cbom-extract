package net.codesup.cbom.examples;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.DirectDecrypter;
import com.nimbusds.jose.crypto.DirectEncrypter;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import io.jsonwebtoken.Jwts;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.util.Arrays;

/** Disposable, in-memory JOSE objects. Tokens and keys are never printed or persisted. */
public final class JoseExamples {
    private JoseExamples() { }

    public static boolean nimbusSignature(byte[] message) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("HmacSHA256");
        generator.init(256);
        SecretKey key = generator.generateKey();
        JWSObject signed = new JWSObject(new JWSHeader(JWSAlgorithm.HS256), new Payload(message));
        signed.sign(new MACSigner(key));
        return signed.verify(new MACVerifier(key));
    }

    public static boolean nimbusEncryption(byte[] message) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        SecretKey key = generator.generateKey();
        JWEObject encrypted = new JWEObject(new JWEHeader(JWEAlgorithm.DIR, EncryptionMethod.A128GCM), new Payload(message));
        encrypted.encrypt(new DirectEncrypter(key));
        JWEObject parsed = JWEObject.parse(encrypted.serialize());
        parsed.decrypt(new DirectDecrypter(key));
        return Arrays.equals(message, parsed.getPayload().toBytes());
    }

    public static boolean jjwtSignature() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("HmacSHA256");
        generator.init(256);
        SecretKey key = generator.generateKey();
        String token = Jwts.builder().subject("public-cbom-example").signWith(key, Jwts.SIG.HS256).compact();
        return "public-cbom-example".equals(Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload().getSubject());
    }

    public static boolean jjwtEncryption(byte[] message) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        SecretKey key = generator.generateKey();
        String token = Jwts.builder().content(message).encryptWith(key, Jwts.KEY.DIRECT, Jwts.ENC.A128GCM).compact();
        byte[] decoded = Jwts.parser().decryptWith(key).build().parseEncryptedContent(token).getPayload();
        return Arrays.equals(message, decoded);
    }
}
