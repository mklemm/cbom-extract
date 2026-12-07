package net.codesup.cbom.examples;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeyTemplates;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.AeadConfig2026;
import com.google.crypto.tink.aead.PredefinedAeadParameters;

import java.util.Arrays;

public final class TinkExamples {
    private TinkExamples() { }

    public static boolean typedAeadRoundTrip(byte[] message) throws Exception {
        KeysetHandle handle = KeysetHandle.generateNew(PredefinedAeadParameters.AES128_GCM, AeadConfig2026.get());
        Aead primitive = handle.getPrimitive(AeadConfig2026.get(), Aead.class);
        byte[] associatedData = new byte[0];
        byte[] encrypted = primitive.encrypt(message, associatedData);
        return Arrays.equals(message, primitive.decrypt(encrypted, associatedData));
    }

    public static boolean namedAeadRoundTrip(byte[] message) throws Exception {
        // Demonstrate the named template API alongside the newer typed parameters.
        AeadConfig.register();
        KeysetHandle handle = KeysetHandle.generateNew(KeyTemplates.get("AES256_GCM"));
        Aead primitive = handle.getPrimitive(Aead.class);
        byte[] associatedData = new byte[0];
        byte[] encrypted = primitive.encrypt(message, associatedData);
        return Arrays.equals(message, primitive.decrypt(encrypted, associatedData));
    }
}
