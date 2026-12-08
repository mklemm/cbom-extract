package net.codesup.cbom.examples.pqc;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

public final class MlKemRoundTrip {
    private MlKemRoundTrip() {}

    public static void main(String[] args) throws Exception {
        KeyPair recipient = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM.Encapsulated sent = MlKemExchange.encapsulate(recipient.getPublic());
        SecretKey received = MlKemExchange.decapsulate(recipient.getPrivate(), sent.encapsulation());

        if (!MessageDigest.isEqual(sent.key().getEncoded(), received.getEncoded())) {
            throw new IllegalStateException("ML-KEM-768 shared secrets differ");
        }
        System.out.println("ML-KEM-768 encapsulation and decapsulation produced the same shared secret.");
    }
}
