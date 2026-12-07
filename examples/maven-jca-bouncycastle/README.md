 b# Maven CBOM example: JCA/JCE and Bouncy Castle

This is a standalone Maven project consuming the CBOM Extract Maven plugin published by the main Gradle build. No example source is required by the scanner at analysis time.

## Generate the CBOM

Use Maven 3.9.9 or later and run Maven with JDK 25 or later. The sample itself compiles to Java 21.

From the `cbom-extract` repository root:

```shell
./gradlew publishAllPublicationsToLocalBuildRepository
mvn -f examples/maven-jca-bouncycastle/pom.xml process-classes
```

The POM resolves the CBOM plugin from the repository at `../../build/repository` relative to the example. Maven resolves Bouncy Castle, Tink, Santuario XML Security, Nimbus JOSE+JWT, and JJWT (including its runtime implementation and JSON provider) normally. If the example is copied elsewhere, override the repository URL with `-Dcbom.repository.url=file:///absolute/path/to/cbom-extract/build/repository`. The plugin version can be overridden with `-Dcbom.plugin.version=...`.

The CBOM plugin's `generate` goal is bound to the `process-classes` phase, so `mvn package` or `mvn verify` also generates the CBOM. The output is `target/reports/cbom.json` relative to the example. Re-run generation for persistent-cache hits; the cache lives in `target/cbom-cache`. `-Dcbom.cacheMode=BYPASS` requests an uncached scan.

Neither compilation nor CBOM generation executes the example's cryptographic operations or uploads the generated document.

To run the example program itself after compilation (optional):

```shell
mvn -f examples/maven-jca-bouncycastle/pom.xml exec:java
```

## Example findings

| Class/method | Example evidence |
|---|---|
| `JcaExamples.sha256` | SHA-256 through JCA |
| `JcaExamples.aesGcmRoundTrip` | AES key generator (256 bits), AES/GCM/NoPadding, 128-bit tag and separate encrypt/decrypt receiver states |
| `JcaExamples.rsaSignAndVerify` | RSA key generation (3072 bits) and SHA256withRSA signature and verification |
| `JcaExamples.sha384ViaHelper`, `sha512ViaHelper` | Two contextual algorithms at the same helper factory instruction |
| `JcaExamples.runtimeSelectedDigest` | Unresolved algorithm input, retained rather than guessed |
| `BouncyCastleExamples.sha256` | Same canonical SHA-256 algorithm via the lightweight API |
| `BouncyCastleExamples.sha3_256` | SHA3-256 with explicit digest width |
| `BouncyCastleExamples.hmacSha256` | HMAC through Bouncy Castle with a dynamically generated key |
| `ExternalConfigurationExamples.rsaFromPropertiesFile` | RSA is known; key size 2048 from `crypto-example.properties` is a conditional parameter |
| `ExternalConfigurationExamples.sha3FromSystemProperty` | Explicit analysis input 512 bits yields a partial SHA3-512 candidate (runtime overrides remain possible) |

### Phase 9: additional API rule packs

| Class/method | Example evidence |
|---|---|
| `JsseExamples.configureTls` | TLS 1.2/1.3 protocol alternatives, enabled cipher suites and client-side engine state; no peer or negotiated session |
| `JsseExamples.additionalTlsParameters` | Configured named groups and signature schemes reconstructed from string arrays |
| `PqcExamples.mlKemRoundTrip` | ML-KEM-768 parameter-set symbol, key generation, encapsulation and decapsulation |
| `PqcExamples.mlDsaSignAndVerify`, `slhDsaSignAndVerify` | ML-DSA-65 and SLH-DSA-SHA2-128s parameter sets, signing and verification |
| `PqcExamples.jcaMlKemKeyGeneration` | ML-KEM-512 parameter specification through JCA with the Bouncy Castle provider |
| `TinkExamples.typedAeadRoundTrip`, `namedAeadRoundTrip` | Typed AES-128-GCM and named AES-256-GCM templates, encryption and decryption |
| `SantuarioExamples.signAndVerify`, `encryptionRoundTrip` | XML signature and digest URIs (RSA/SHA-256 and SHA-256), AES-128-GCM URI and cipher modes |
| `JoseExamples.nimbusSignature`, `nimbusEncryption` | Nimbus JOSE HS256 and direct-key A128GCM header configuration, signing, verification and cipher operations |
| `JoseExamples.jjwtSignature`, `jjwtEncryption` | JJWT HS256 and direct-key A128GCM builder arguments, signed and encrypted content parsing |

These are configured procedures, not observations of production sessions or keys. In particular, operation sites whose receiver or runtime algorithm cannot be proven stay partial or unresolved.

### Phase 10: advanced interprocedural analysis

| Method in `InterproceduralExamples` | Expected contextual evidence |
|---|---|
| `allocatedDigest` | Returned strategy allocation resolves the virtual/interface call to the SHA-256 implementation |
| `alternativeDigest` | Two possible concrete strategies give SHA-256 and SHA-384 alternatives |
| `partialDigest` | SHA-256 remains a partial candidate alongside an opaque runtime strategy |
| `recursiveDigest` | Recursive factory resolves to SHA-512 within the configured recursion budget |
| `configuredKey` | Allocation-driven interface call configures the same AES key generator with 192 bits |
| `alternativeConfiguredKey` | Conflicting configurations (192/256 bits) retain both source calls without claiming a definite width |
| `recursiveConfiguredKey` | Receiver configuration through a bounded recursive helper propagates the 256-bit size to key generation |

The POM declares `CryptoExample.contextualDemo` as the contextual entry point (depth 6, up to 4 recursive visits and 4 dispatch targets). This keeps the contextual demonstration focused rather than expanding every third-party helper from the runtime `main` method. The physical-reference scan still covers the entire application, including `phase9Demo`, and the non-crypto dependencies; reached crypto implementation paths still contribute evidence. The CBOM retains both baseline and contextual occurrences, dispatch and allocation provenance, and explicit uncertainty.

### External configuration

The POM enables configuration analysis and explicitly supplies the analysis-only value of `cbom.example.sha3.bits`. The application itself defaults to 384 bits if its actual runtime property is absent. The scanner preserves the configured candidate, property key, origin, resource location and possible runtime override instead of treating it as an unconditional constant.

To select a different **analysis** input (without changing the demo's actual runtime setting):

```shell
mvn -f examples/maven-jca-bouncycastle/pom.xml -Dcbom.example.sha3.configuredBits=256 process-classes
```

Change the bundled example resource to vary the RSA candidate. The integration tests change both inputs, verify updated conditional evidence even with cached declaration indexes, and confirm that ambient scanner JVM properties cannot influence the result. Configuration-dependent evidence is recomputed on every scan; only declaration indexes remain cache-eligible.

The crypto libraries are identified automatically through their resolved Maven coordinates. They remain implementation-side and do not seed an independent scan of all their supported algorithms. Additional evidence may arise from the reached implementation paths. JDK implementation bodies are opaque in this example; JCA/JCE and JSSE call sites still contribute evidence. The target Java release differs from the scanner JDK, so an explicit JDK release diagnostic is expected. Unresolved or unsupported analysis paths in real dependencies may produce additional diagnostics.

## Optional upload

After generation and review, upload the existing CBOM explicitly:

```shell
CBOMKIT_BASE_URL=https://your-mnemosyne-server.example \
  mvn -f examples/maven-jca-bouncycastle/pom.xml cbom:upload
```

For the [local CBOMkit deployment](../../local-cbomkit/README.md), upload to the loopback API without authentication:

```shell
CBOMKIT_BASE_URL=http://127.0.0.1:8081 CBOMKIT_AUTH_MODE=none \
  mvn -f examples/maven-jca-bouncycastle/pom.xml cbom:upload
```

The existing example project identifier (its Maven PURL) is retained, allowing the expanded document to replace the earlier example inventory. Open the [local frontend](http://127.0.0.1:8001/) to inspect it.

Configure authentication through the documented `CBOMKIT_*` environment variables, not the POM. Upload is not bound to any lifecycle phase. No actual deployment or credentials are required for local generation.

The Java example code uses disposable, randomly generated keys and nonce material; it prints only verification results and output lengths. It is an analysis fixture, not a production key-management implementation.
