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

### Cryptography in a transitive dependency

Maven resolves Commons Codec through the dependency chain `maven-jca-bouncycastle → xmlsec → commons-codec`. The example POM declares Santuario `xmlsec` directly. `CryptoExample.contextualDemo` calls `DigestUtils.sha3_224(byte[])` from the transitive JAR.

After running `process-classes`, look for `SHA3-224` in `target/reports/cbom.json`. The finding identifies `DigestUtils.getMessageDigest` as the caller of `MessageDigest.getInstance` and links the occurrence to `pkg:maven/commons-codec/commons-codec@1.18.0`. The digest operation in `DigestUtils.sha3_224` also resolves to `SHA3-224`. Running the optional demo prints a digest length of 28 bytes.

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
| `StaxXmlSecurityExamples.signAndVerify` | Streaming RSA/SHA-256 signature, global SHA-256 and per-part SHA-384 digest, canonicalization and transform configuration, outbound/inbound engine provenance |
| `StaxXmlSecurityExamples.encryptionRoundTrip` | Streaming AES-128-GCM content encryption, RSA-OAEP key transport, separately configured SHA-256 OAEP digest and MGF1-SHA-256 |
| `JdkXmlSignatureExamples.signAndVerify` | RSA/SHA-256 and two ordered reference digests (SHA-256 and SHA-384), linked from the factories to signing and local validation. Validation of the separately unmarshalled signature stays unresolved. |
| `JoseExamples.nimbusSignature`, `nimbusEncryption` | Nimbus JOSE HS256 and direct-key A128GCM header configuration, signing, verification and cipher operations |
| `JoseExamples.jjwtSignature`, `jjwtEncryption` | JJWT HS256 and direct-key A128GCM builder arguments, signed and encrypted content parsing |

These are configured procedures, not observations of production sessions or keys. In particular, operation sites whose receiver or runtime algorithm cannot be proven stay partial or unresolved. The StAX examples require the Jakarta XML Binding runtime included in this POM; they stream only in-memory, locally created XML and consume the full inbound reader before returning. The JDK example requires no external XML security provider. Both share canonical algorithm identities with the DOM example, while algorithms supplied by unmarshalling or inbound processing remain unresolved.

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

The Santuario DOM example attaches a mutable signature element to a DOM tree before signing, so its receiver algorithm is reported as partial. The StAX example retains the configured RSA signature and the SHA-384 digest override when it creates the outbound writer. The writer processes the actual elements later. The inbound reader's algorithms come from the XML and remain unresolved in the CBOM.

## Optional upload

After generation and review, export `CBOMKIT_BASIC_USERNAME` and `CBOMKIT_BASIC_PASSWORD` for the [VPS](https://cbomkit.codesup.net/), then run from the project checkout root:

```shell
mvn -f examples/maven-jca-bouncycastle/pom.xml -Pcbomkit-vps cbom:upload
```

Select the [Cressida](http://cbomkit.fornax.arpa/) profile for unauthenticated uploads on the Fornax LAN:

```shell
mvn -f examples/maven-jca-bouncycastle/pom.xml -Pcbomkit-cressida cbom:upload
```

The goal uploads `target/reports/cbom.json` under its versioned Maven PURL by default. An upload with the same identifier replaces the previous record.

For another deployment, invoke the upload goal with that deployment's runtime configuration:

```shell
CBOMKIT_BASE_URL=https://your-mnemosyne-server.example \
  mvn -f examples/maven-jca-bouncycastle/pom.xml cbom:upload
```

Configure authentication through the documented `CBOMKIT_*` environment variables. Upload is a separate command. Local generation runs without a repository connection or credentials.

The Java example code uses disposable, randomly generated keys and nonce material; it prints only verification results and output lengths. It is an analysis fixture, not a production key-management implementation.
