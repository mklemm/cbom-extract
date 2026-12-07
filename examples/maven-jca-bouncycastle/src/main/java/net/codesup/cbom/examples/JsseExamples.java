package net.codesup.cbom.examples;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;

/** Local TLS configuration only: no sockets, connections or negotiated peer session. */
public final class JsseExamples {
    private JsseExamples() { }

    public static String configureTls() throws Exception {
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(null, null, null);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);
        engine.setEnabledProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
        engine.setEnabledCipherSuites(new String[]{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"});
        // A local engine can start its handshake without a network or peer.
        engine.beginHandshake();
        String status = engine.getHandshakeStatus().name();
        engine.closeOutbound();
        return status;
    }

    public static SSLParameters additionalTlsParameters() {
        SSLParameters parameters = new SSLParameters();
        parameters.setNamedGroups(new String[]{"x25519", "secp256r1"});
        parameters.setSignatureSchemes(new String[]{"ed25519", "rsa_pss_rsae_sha256"});
        return parameters;
    }
}
