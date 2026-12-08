package net.codesup.cbom.examples.pqc;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

public final class MlKemExchange {
    private MlKemExchange() {}

    public static KEM.Encapsulated encapsulate(PublicKey recipient) throws GeneralSecurityException {
        return KEM.getInstance("ML-KEM-768").newEncapsulator(recipient).encapsulate();
    }

    public static SecretKey decapsulate(PrivateKey recipient, byte[] encapsulation)
            throws GeneralSecurityException {
        return KEM.getInstance("ML-KEM-768").newDecapsulator(recipient).decapsulate(encapsulation);
    }
}
