# cbom-extract

A JVM bytecode-based Cryptographic Bill of Materials (CBOM) scanner, with separate Gradle and Maven integrations. See [ARCHITECTURE.md](ARCHITECTURE.md) for the architecture and implementation roadmap.



## Modules

| Module | Responsibility |
|---|---|
| `analysis-api` | Build-tool-independent analysis contracts |
| `bytecode-analysis` | ASM implementation and abstract interpretation |
| `crypto-model` | Normalized assets, uncertainty, and provenance |
| `crypto-rules-api` | Extensible cryptographic API knowledge contracts |
| `crypto-rules-jca` | JCA/JCE rules |
| `crypto-rules-bouncycastle` | Bouncy Castle lightweight and post-quantum API rules |
| `crypto-rules-jsse` | TLS protocol, cipher-suite and handshake rules |
| `crypto-rules-tink` | Tink templates, predefined parameters and primitive operations |
| `crypto-rules-santuario` | Apache Santuario DOM/StAX XML security and Java XML Digital Signature (JSR 105) |
| `crypto-rules-jose` | Independent Nimbus JOSE+JWT and JJWT rule packs |
| `classpath-scanner` | Standalone scanner orchestration |
| `analysis-cache` | Optional persistent analysis cache |
| `cyclonedx-export` | CBOM serialization and validation |
| `cbomkit-client` | Independent Mnemosyne upload |
| `build-integration` | Shared local generation workflow for resolved build metadata |
| `test-fixtures` | Representative binary inputs for scanner tests |
| `gradle-plugin` | Gradle adapter |
| `maven-plugin` | Maven adapter |

Phases 1–10 (static analysis) are implemented. Phase 10 extends the bounded interprocedural analysis originally introduced before the persistent cache. A local CBOMkit 2.3.0 deployment and explicit live repository integration tests are available. General heap analysis, exhaustive API coverage and optional runtime instrumentation remain future work. The original, unused `app` and `utils` scaffolds are not included in the active build.

## Use the build-tool plugins (Phase 8)

The Gradle and Maven adapters use the same local generation workflow as the library API. They take the compiled main output and resolved direct/transitive production runtime classpath, identify crypto API dependencies, scan and write validated CycloneDX 1.7 JSON. Test outputs and test-only and compile-only/provided dependencies are excluded by default. Dependency resolution is the build tool's responsibility; the analysis and export themselves do not access the network.

Both plugins run in the build tool's JVM (Java 25 or newer is required for the scanner). The integration tests use Gradle 9.8.0 and Maven 3.10.2; the Maven plugin targets Maven's 3.9.9 API. They can analyze older class files; the JDK crypto API declarations come from the JVM executing the scanner.

### Build the plugin artifacts

```shell
./gradlew publishAllPublicationsToLocalBuildRepository
```

This publishes the plugins, Gradle plugin marker and shared libraries to `build/repository` in this checkout, without writing to the user's Maven local repository or to any remote repository. Coordinates use group `net.codesup.cbom` and version `1.0.0` by default (override with `-PcbomVersion=...`). Alternatively, explicitly run `./gradlew publishToMavenLocal` if you want to use your Maven local repository.

See the [release instructions](RELEASING.md) to publish the Maven plugin and shared libraries to Maven Central and the Gradle plugin to the Gradle Plugin Portal.

### Gradle

In the consuming project's `settings.gradle.kts` (use the actual absolute path to the checkout's repository):

```kotlin
pluginManagement {
    repositories {
        maven { url = uri("/path/to/cbom-extract/build/repository") }
        mavenCentral()
        gradlePluginPortal()
    }
}
```

In `build.gradle.kts` of the Java or Kotlin/JVM module:

```kotlin
plugins {
    java
    id("net.codesup.cbom") version "1.0.0"
}

group = "com.example"
version = "1.0.0"

cbom {
    // Optional additional crypto APIs beyond the built-in identification catalog:
    // additionalApiDependencies.add("com.example:crypto-library")
    traceJdkBodies.set(false)
    interprocedural.set(true)
    // targetJavaRelease.set(21) // explicit override, if needed
}
```

```shell
./gradlew generateCbom
# Only when publication is explicitly desired (configure authentication in the environment):
CBOMKIT_BASE_URL=https://cbomkit.example.org ./gradlew uploadCbom --no-configuration-cache
```

`generateCbom` builds the main classes and any necessary project dependency artifacts, then resolves the main source set's runtime configuration. It does not compile tests or upload anything. The output defaults to `build/reports/cbom.json` in the analyzed module. Generation works with the Gradle configuration cache; it runs the scanner on every invocation, using the separate content-addressed analysis cache rather than Gradle's output/build cache. `uploadCbom` reads an existing document independently, so it can also run without an available runtime classpath. Neither task is attached to `build` or `check` by default. For multi-project builds, apply the plugin to the JVM modules of interest and invoke the task on those modules.

### Maven

For a complete runnable Maven consumer with the generation goal bound to its lifecycle, see [examples/maven-jca-bouncycastle](examples/maven-jca-bouncycastle/README.md). It exercises JCA/JCE, Bouncy Castle, the Phase 9 JSSE/PQC/Tink/Santuario/JOSE packages, and Phase 10 contextual dispatch, recursion and receiver-state propagation.

For a focused example that produces a Quantum Safe CBOM on Cressida, see the [ML-KEM-768 Maven example](examples/maven-pqc/README.md).

The [HTML-to-PDF Maven example](examples/maven-indirect-crypto/README.md) shows how the scanner finds JCA calls in a transitive dependency when the application only renders a document.

Add the plugin repository and plugin declaration to the consuming project's POM (use the actual absolute repository path):

```xml
<pluginRepositories>
    <pluginRepository>
        <id>cbom-extract-local</id>
        <url>file:///path/to/cbom-extract/build/repository</url>
        <snapshots><enabled>true</enabled></snapshots>
    </pluginRepository>
</pluginRepositories>
<build>
    <plugins>
        <plugin>
            <groupId>net.codesup.cbom</groupId>
            <artifactId>cbom-extract-maven-plugin</artifactId>
            <version>1.0.0</version>
            <configuration>
                <!-- Optional selectors for additional resolved crypto libraries:
                <additionalApiDependencies>
                    <dependency>com.example:crypto-library</dependency>
                </additionalApiDependencies>
                -->
                <traceJdkBodies>false</traceJdkBodies>
                <interprocedural>true</interprocedural>
            </configuration>
        </plugin>
    </plugins>
</build>
```

```shell
mvn compile cbom:generate
# Separate explicit operation; no compilation or runtime dependency resolution:
CBOMKIT_BASE_URL=https://cbomkit.example.org mvn cbom:upload
```

The fully qualified goal names are `net.codesup.cbom:cbom-extract-maven-plugin:1.0.0:generate` and `...:upload`. Generation needs the compiled main output; invoke it after `compile` or optionally bind the `generate` goal at `process-classes` in your POM. There is no automatic upload lifecycle binding. The output defaults to `target/reports/cbom.json`, respecting custom Maven build directories. Reactor POM-only projects are skipped; each compiled module generates its own CBOM. Use `-Dcbom.skip=true` to skip an explicitly requested goal.

The JCA/JCE and ML-KEM-768 Maven examples provide `cbomkit-vps` and `cbomkit-cressida` profiles for direct use with `cbom:upload`. The upload goal accepts `cbom.upload.baseUrl`, `cbom.upload.authMode`, and `cbom.upload.allowInsecureHttp` as Maven properties. When set, they take precedence over the corresponding environment settings. The goal reads credentials from the environment.

### Configuration and provenance

The adapters record component GAV, artifact SHA-256, classpath role and PURL when valid. PURLs use actual build coordinates (including Maven artifact classifiers where available); they are never guessed from filenames. Gradle captures the selected runtime component dependency edges and Maven preserves available selected dependency trails and direct declarations. Dependencies without unambiguous scanned binary endpoints remain partial. Gradle project dependencies are supported; a plain file dependency or explicitly supplied server JAR can have an unknown component identity.

| Setting (Gradle extension / Maven plugin configuration) | Default / purpose |
|---|---|
| `outputFile` | Module build directory `reports/cbom.json` |
| `cacheDirectory`, `cacheEnabled` | Module build directory `cbom-cache`; enabled |
| `cacheMode` | `READ_WRITE`; also `READ_ONLY`, `REFRESH`, `BYPASS` |
| `targetJavaRelease` | Gradle main Java compiler release or target; Maven main compiler release or target when available, otherwise scanner JVM |
| `includeJdk` | `true`; include JDK cryptography APIs |
| `additionalApiDependencies` | Resolved dependency selectors, `group:name` or `group:name:version` |
| `providedArtifacts` | Explicit extra production runtime JARs/class directories, with role `PROVIDED` |
| `additionalApiJars` | Exact API JAR paths already included in the runtime or provided inputs |
| `implementationArtifacts`, `implementationPackagePrefixes` | Mark additional implementation-side artifacts/packages; these do not add classpath inputs |
| `traceJdkBodies`, `maxTraceDepth`, `maxTraceMethods` | `true`, 24, 2000 |
| `interprocedural` | `false`; opt in to bounded Phase 10 contextual analysis |
| `entryPoints` | Empty; optional exact client method roots, e.g. `com.example.App#main([Ljava/lang/String;)V` (requires `interprocedural`) |
| `interproceduralMaxDepth`, `interproceduralMaxRecursiveVisits`, `interproceduralMaxDispatchTargets` | 6 call edges, 4 visits per declaration, 8 dispatch bodies; bounded ranges 1–16, 1–16, 1–8 |
| `resolveConfiguration`, `analysisSystemProperties` | `false`, empty map; opt in to classpath properties and explicitly supplied system-property candidates |

Gradle's file-collection settings accept paths via e.g. `providedArtifacts.from(files("server/crypto.jar"))` and `additionalApiJars.from(files("server/crypto.jar"))`. In Maven, use list XML items such as `<providedArtifacts><artifact>${project.basedir}/server/crypto.jar</artifact></providedArtifacts>` and `<additionalApiJars><jar>...</jar></additionalApiJars>`. Scalar Maven options can also be set with `-Dcbom.<name>=<value>`. Set Gradle's cache mode with `cacheMode.set(net.codesup.cbom.cache.CacheMode.BYPASS)` or Maven's with `-Dcbom.cacheMode=BYPASS` to avoid cached analysis.

Both upload operations read the existing configured output file or an override via `CBOMKIT_CBOM_FILE` (relative paths are resolved against the module directory). They share the environment variables and validation/authentication/retry policy described below. If the application does not have a versioned PURL, supply `CBOMKIT_PROJECT_IDENTIFIER` explicitly. No secrets are build configuration properties. No Mnemosyne server is contacted during generation or ordinary builds; integration tests use only a loopback mock. Build-tool offline switches limit dependency resolution, not an explicitly requested upload.

Limitations: this increment supports ordinary JVM source sets and Maven project outputs, not Android variants, custom source-set aggregation or cross-module aggregate CBOMs. Dependency graph coverage is partial, especially Gradle file/multi-artifact/platform dependencies and Maven alternate incoming paths. Explicit provided file inputs have no inferred build graph edges. CBOM attachment to publication with a classifier is not automatic. Use the standalone library API for other classpath shapes.

## Scan a resolved classpath

Maven, Gradle, or another caller supplies an explicit ordered list of compiled class directories and JARs. No dependency resolution or class loading happens in the scanner. Use optional component metadata from the build tool rather than parsing coordinates from filenames.

```kotlin
import net.codesup.cbom.analysis.*
import net.codesup.cbom.scanner.*
import java.nio.file.Path

val classpath = Classpath(
    entries = listOf(
        ClasspathEntry(Path.of("build/classes/kotlin/main"), role = ClasspathRole.APPLICATION),
        ClasspathEntry(Path.of("libs/example-api.jar"),
            ComponentIdentity("com.example", "example-api", "1.0"),
            ClasspathRole.RUNTIME_DEPENDENCY),
        // Include all resolved runtime dependencies, including Bouncy Castle if present.
    ),
    targetJavaRelease = 21,
)
// First identify crypto libraries from the build tool's resolved component metadata.
val plan = CryptoLibraryIdentification.identify(
    classpath,
    additionalApiDependencies = listOf(ApiTarget.Dependency("com.example", "example-api")),
)
val result = ClasspathScanner().scan(plan)

println(plan.searchTargets)
println(plan.searchScope.entries)
result.occurrences.forEach { println(it) }
result.implementationTrace.publicApiCalls.forEach { println(it) }
result.cryptoInventory.assets.forEach { println(it) }
result.cryptoInventory.findings.forEach { println(it) }
result.cryptoInventory.unclassified.forEach { println(it) }
result.diagnostics.forEach { println(it) }
```

`Classpath.of(paths, targetJavaRelease)` is a convenience when coordinates are unavailable. The scanner accepts class directories as well as binary JARs, and honors classpath order and multi-release selection. Test-only entries must be excluded by the caller when constructing the production classpath.

## Search targets versus search scope

- **Search targets:** public crypto API declarations, including exported JDK cryptography namespaces and resolved crypto library artifacts. The preliminary identification step recognizes the dependency selectors advertised by the knowledge base (initially `org.bouncycastle`) and additional explicit dependency coordinates. A resolved library is *present*, not yet evidence of use.
- **Search scope:** the build artifact and resolved non-crypto dependencies, in original classpath order. Implementation artifacts remain available for declaration resolution, but are never independent discovery roots.
- **Implementation boundary:** add supporting artifact paths or package prefixes with `AnalysisBoundary`, or restrict the search scope to particular client artifacts. Implementation classification takes precedence. Set `inferWholeTargetArtifacts = false` for a mixed artifact when using package-based API identification.

For classpaths without component metadata, `ClasspathScanner().scan(classpath, targets = ApiTarget.DEFAULTS)` is a fallback. It recognizes the JDK's exported `java.security`, `javax.crypto`, `javax.net.ssl`, and `javax.xml.crypto` namespaces and public Bouncy Castle classes under `org.bouncycastle`. Omitting the `targets` argument additionally selects artifacts identified by the knowledge base's resolved component selectors. Explicit targets may also be selected by exact JAR path or filename. Unresolved or ambiguous selectors produce diagnostics. The public API index is derived from bytecode access flags (including enclosing classes), not a catalog of officially supported methods. Matching uses the full JVM method descriptor and a conservative inherited-declaration lookup, not runtime dispatch.

## Rooted implementation trace

`ScanResult.occurrences` is limited to client call sites crossing the boundary. The separate `implementationTrace` is seeded exclusively from those calls; it follows selected implementation method bodies, including private helpers, and preserves caller-to-callee edges and per-method provenance. Unreached methods in a target library cannot contribute usage evidence. The graph is cycle-safe, retains all entry points, and supports root-specific evidence via `publicApiCallsFrom(entryPoint)`. The CBOM exporter consumes the normalized inventory built from root occurrences and their traced public API calls, not every implementation declared in a resolved artifact.

The baseline trace is bounded by `ImplementationTraceOptions` (depth and number of bodies); abstract/native declarations, unknown dispatch, and reached limits remain explicit. Open virtual calls follow a possible declared body, not all available implementations. The optional contextual pass adds allocation-driven virtual dispatch and proven local branch selection without changing this baseline trace. Indirect provider selection, reflection and callback re-entry remain unresolved. This is potential method-level reachability from a client reference, not a proof of runtime execution or a complete call graph.

Every discovered call has its artifact SHA-256, component identity when supplied, class entry, caller, instruction index, optional debug location, invoked and resolved method signatures, target membership, and argument descriptors.

## Constant propagation and names

Phase 2 performs bounded forward abstract interpretation in each reached method using ASM frames. It reconstructs literals, local copies, arithmetic and bitwise expressions, primitive conversions, increments, array lengths (never contents), selected pure JDK string/number operations, non-escaping Java 8/Kotlin string-builder concatenation chains, and modern `StringConcatFactory` concatenation recipes. Field reads use the effective classpath definition: a `static final` `ConstantValue` attribute or a proven simple, straight-line, pure static initializer can supply a value. Mutable fields and runtime-dependent initializers remain unknown. No scanned class is loaded or executed.

Each `InvocationArgument` includes its declaration's `parameterName` from `MethodParameters` or the entry-scope `LocalVariableTable` when present. Its `origins` retain actual field signatures, origin kind (`CONSTANT_VALUE_ATTRIBUTE`, `STATIC_INITIALIZER`, or `UNRESOLVED_VALUE`), named caller locals, caller parameter names/indices, and the computation instructions that contributed to the argument. Names are optional: stripped debug information and inlined constants cannot reliably be reconstructed. `semanticLabels` separately identifies documented value meanings, such as `Cipher.ENCRYPT_MODE` for the value `1`, without claiming that the source contained that field reference.

`ArgumentEvidence` distinguishes `Known`, `Alternatives`, `Conditional` (configuration-derived candidates with unknown runtime alternatives), `Partial` (approved helper-return candidates with an unresolved alternative), `Unknown`, and `NotDisclosed`. Bounded alternative joins and provenance tracking ensure termination; an unresolved input is not silently discarded and loop widening can yield `Unknown`. Only allowlisted non-secret metadata for exact method signatures and argument positions is disclosed (e.g. algorithm names, known provider names and key sizes). `MetadataAllowlist` supports explicit enumerations, case-insensitive algorithm tokens, bounded numeric ranges, documented public static final object-field symbols, and explicitly approved inline string lists. Never approve passwords, keys, payloads, or arbitrary application values. Raw intermediate constants and general array contents are not part of the result model. General branch correlations, arbitrary or state-changing calls, instance field values and general mutable builders are not inferred.

### Configuration-derived parameters

Opt in to bounded configuration analysis with an explicit input snapshot:

```kotlin
val configuration = ConfigurationInputs(
    enabled = true,
    systemProperties = mapOf("example.sha3.bits" to "512")
)
val result = ClasspathScanner().scan(plan, configuration = configuration)
```

In Gradle:

```kotlin
cbom {
    resolveConfiguration.set(true)
    analysisSystemProperties.put("example.sha3.bits", "512")
}
```

In Maven:

```xml
<configuration>
    <resolveConfiguration>true</resolveConfiguration>
    <analysisSystemProperties>
        <example.sha3.bits>512</example.sha3.bits>
    </analysisSystemProperties>
</configuration>
```

These are analysis-only inputs, not assignments to the application's or scanner JVM's system properties. Supplying a nonempty explicit map also enables configuration analysis. Supply **only non-secret configuration metadata** through build settings, because build tools may log their own configuration. Gradle generation with an explicit map is not compatible with its configuration cache; use `--no-configuration-cache`. The scanner never consults ambient system properties or environment variables to resolve application values.

Supported patterns are fresh, non-escaping local `java.util.Properties` objects initialized with one successful `load(InputStream)` from a literal classpath `.properties` resource, followed by `getProperty`. Resolve resources from scanned class directories/JARs (including class-relative names and supported classloader resource patterns), or from explicitly supplied resource-only directories such as Gradle's separate compiled resources output. Use Java's standard properties parsing semantics. Also model `System.getProperty(String)` and `System.getProperty(String, String)`: a supplied value takes precedence over a proven literal default, but runtime replacement remains possible. Numeric parsing, arithmetic, concatenation and Stage 3 scalar propagation retain conditional certainty and the originating property key, source kind, physical resource location and call-site provenance.

For example, RSA size 2048 from a bundled file is a conditional size, not guaranteed runtime key size. Supplied SHA-3 width 512 yields a conditional parameter and a **partial** SHA3-512 algorithm candidate, not an unconditional algorithm assertion. Missing resources/keys without a default, unreadable/oversized files, uncertain paths, arbitrary filesystem reads, custom classloader lookups, `load(Reader)`, mutable/escaped properties objects, ambiguous loads, and unsupported cross-method properties-object protocols remain unknown. Reads are restricted to classpath resources (64 KiB per resource, at most 64 distinct resource names per scan); unsafe paths or symlinks are rejected. No application code is executed.

With configuration analysis enabled, only declaration indexes are eligible for persistent caching. Resolution-dependent evidence is recomputed from scan-local resource snapshots and explicit inputs every time, so changed resources or system properties cannot cause stale findings. Raw property values and their hashes are never persisted in the analysis cache; unsupported or unapproved values remain undisclosed. See the [Maven example](examples/maven-jca-bouncycastle/README.md) for both forms of input.

The scanner uses the running JDK's public API signatures and can trace JDK crypto implementation bodies from its runtime image (`jrt:`). A different target release produces a diagnostic; `traceJdkBodies = false` treats these declarations as opaque endpoints. The target release controls multi-release JAR selection but does not prevent parsing older class-file versions. Bounded interprocedural propagation is available as described below; general heap, reflective, native, and runtime analysis is not implemented.

## Cryptographic procedure knowledge base

`ScanResult.cryptoInventory` contains canonical procedure assets, rule-matched findings, and unclassified call sites. Its stable asset IDs deduplicate equivalent algorithms across APIs while retaining distinct occurrence IDs and root-linked implementation provenance. For example, `SHA256`, `sha-256`, the SHA-256 OID and Bouncy Castle `SHA256Digest` normalize to the same SHA-256 hash asset. An explicit JCA `AES/GCM/NoPadding` transformation normalizes to AES-GCM with mode and padding properties; bare `AES` has no inferred mode, padding, provider or key size. `AES_128/GCM/NoPadding` carries an explicitly specified key size.

Each finding stores a versioned rule reference, exact invocation and origin, role (factory, configuration, operation or parameter specification), algorithm evidence, and normalized parameters referring to the original `InvocationArgument` (including names and provenance). Unknown and partially resolved algorithms remain visible; alternatives link to candidate assets with explicit certainty. A key-size configuration or operation on an unlinked receiver is **not** attached to a nearby factory merely because it appears in the same method.

The initial `JcaRulePack` covers documented JCA/JCE factories, configuration and operations, selected JSSE/TLS and KEM APIs and parameter specifications. `BouncyCastleRulePack` covers selected lightweight digest variants, block/asymmetric cipher engines and wrappers, HMAC, RSA signer/key generation, PBKDF2 and parameter objects. BC concrete types can establish an algorithm identity; composed wrappers such as `GCMBlockCipher` retain known mode and links to the underlying cipher's creation evidence when available, without inventing a complete combined procedure. Read-only and unsupported signatures are retained as unclassified evidence, not silently counted as cryptographic use. The fixture tests exercise JDK 25 and `bcprov-jdk18on` 1.87 signatures.

### Phase 9 rule packs

The default knowledge base includes the following additional packs. Artifact selection uses actual resolved coordinates; the listed libraries are implementation-side, not independent usage roots. The original application and non-crypto dependencies remain the search scope. No crypto library is added to the application's runtime or the scanner's production dependencies merely to enable a pack.

| Pack | Tested API | Initial semantic coverage |
|---|---|---|
| `jsse` | JDK 25 | Enabled protocols, cipher suites, named groups and signature schemes; client-auth and client/server mode; engine creation and handshake; configured choices are not negotiated results |
| `bouncycastle-pqc` | `bcprov-jdk18on` 1.87 | Lightweight ML-KEM, ML-DSA, SLH-DSA and explicit pre-hash variants; parameter sets, key generation, sign/verify, encapsulation/decapsulation |
| `jdk-jca-jce` (extended) | JDK 25 / BC 1.87 names | PQC provider algorithm aliases and selected JDK/BC parameter-specification field constants |
| `tink` | `com.google.crypto.tink:tink` 1.24.0 | Curated named and predefined key parameters, keyset generation, AEAD/deterministic AEAD/hybrid, MAC and signature interfaces |
| `santuario` | `org.apache.santuario:xmlsec` 4.0.4 | XML signature and digest URIs, XML encryption and key wrapping, configuration/operation links |
| `santuario-stax` | `org.apache.santuario:xmlsec` 4.0.4 | Streaming signature/digest, per-part digests, content encryption, key transport, MGF, actions, canonicalization and inbound/outbound processing |
| `jdk-xml-dsig` | Java `java.xml.crypto` module | JSR 105 signature/digest factories, HMAC parameter specifications, XML transforms and canonicalization, signing and verification |
| `nimbus-jose` | `com.nimbusds:nimbus-jose-jwt` 10.11 | JWS/JWE header algorithms, JWE content encryption and separate key-management choices, sign/verify/encrypt/decrypt |
| `jjwt` | `io.jsonwebtoken:jjwt-api` and `jjwt-impl` 0.13.0 | Modern and legacy signing configuration, JWE encryption configuration, token parsing operations with runtime algorithms unresolved |

For example, `SSLContext.getInstance("TLSv1.3")` and a configured `setEnabledProtocols(new String[]{"TLSv1.3", "TLSv1.2"})` use shared protocol identities. The latter preserves the ordered configuration list and candidate alternatives, not an observed negotiation. Tink's `PredefinedAeadParameters.AES128_GCM`, Santuario's `XMLCipher.AES_128_GCM`, and JOSE `A128GCM` converge on the same AES-128-GCM asset. Each occurrence and the originating field/argument remain independently attributable. A parameter-set field such as `MLKEMParameters.ml_kem_768` yields a symbolic reference and a normalized ML-KEM-768 configuration. Dynamic keys do not reveal the parameter set of a signer or KEM instance.

The three XML rule packs share a case-sensitive map of standard algorithm URIs. Equivalent DOM, StAX and JSR 105 selections contribute to the same canonical asset. StAX links properties and per-part settings to the engine factory's argument snapshot. Streaming entry points allow combined actions, and inbound algorithms depend on the stream.

The JSR 105 pack follows the signature method and ordered reference digests through `newSignedInfo` and `newXMLSignature` into local signing and validation. Reference lists can flow through fixed-arity `List.of(...)`, local aliases and bounded helper calls. Signature-only and reference-only validation carry their respective algorithm configuration. Unmarshalled signatures and unproven reference lists remain unresolved. XML canonicalization and transforms are recorded as metadata.

Symbolic evidence is permitted only for an explicitly listed public, static, final reference-valued field, with exact owner, name and descriptor at the selected argument position. No object is loaded or evaluated. The symbolic reference means that the bytecode refers to the documented API constant; it is not a recovered object value. Unapproved fields, dynamic objects and a join with an unknown alternative remain unresolved. The string-list analysis is deliberately narrow: one complete straight-line literal `new String[]{...}` used immediately as the final call argument, at most 16 elements, all approved for that position. General arrays, local/field arrays or nonliteral elements remain unknown, and any unapproved member suppresses the entire list.

Limitations: the rule sets are curated, not exhaustive. Tink keysets loaded at runtime, dynamic templates, arbitrary fluent builders and configuration registries are not decoded. JOSE's content-encryption algorithm is the primary JWE asset; a separately selected key-management ID is retained as a distinct parameter, not misrepresented as an alternative content-encryption procedure. Token payloads, passwords, private keys, base/reference URIs and key data are never disclosed. Unsupported overloads and names continue to produce unclassified or unresolved evidence. No library presence, configured action, or potential algorithm implies that a runtime operation occurred.

The phase-specific test suite compiles synthetic Java against the resolved real library JARs, scans without executing it, checks the exact public declarations of all six new packs, exercises unknown inputs/alternatives and non-secret provenance, verifies cross-pack deduplication and cache reuse, and validates the export against CycloneDX 1.7:

```shell
./gradlew :classpath-scanner:test --tests 'net.codesup.cbom.scanner.Phase9RulePackTest'
```

### Receiver state and data flow

Phase 4 introduces method-local `ObjectIdentity` values based on real allocation and modeled fresh factory-result instruction sites. ASM tracks possible reference identities through stack copies, locals, casts and control-flow joins. A second bounded forward pass over ASM's normal and exceptional edges records reaching constructor/factory and configuration call sites. Unique, non-repeated receivers receive strong configuration updates; ambiguous identities retain possible previous and new configurations. Independent receiver objects do not share state. Configurations replace their modeled slot rather than accumulate unconditionally.

For example:

```java
KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
KeyPairGenerator alias = generator;
alias.initialize(3072);
generator.generateKeyPair();
```

The operation's `procedure.algorithm` resolves to RSA key generation and `AlgorithmSource.Receiver` links to the factory finding. Its `correlation.receiver` contains the same abstract object identity and the reaching initialization finding; `correlation.effectiveParameters` links the approved key size of 3072 bits back to that initialization's original argument and provenance. The configured key size is not silently made part of the factory's canonical algorithm identity. A subsequent initialization replaces this size at later operations. A `GCMParameterSpec` or BC `RSAKeyGenerationParameters` linked through an approved parameter-object role similarly contributes constructor metadata to the configuration and subsequent operation, including the intervening configuration finding ID.

Branching receivers remain separate candidates; a configuration on only one branch is marked possibly absent, and competing configurations retain their call-site alternatives rather than inventing a definite parameter. Unknown calls, escaping arguments, field/array stores, exceptional calls and repeated allocation sites weaken associations; historical evidence is retained and inherited parameters are only marked definite when supported. Untracked inputs and unknown results do not acquire an identity. Limits (8 identities per reference, 16 reaching calls per slot, 128 objects and 50,000 state transfers per method) bound analysis; resource exhaustion emits a diagnostic without losing recognized invocations or their scalar argument evidence.

This baseline is intraprocedural may-analysis of referenced usage, not a proof of runtime execution, provider choice, successful initialization or cryptographic correctness. Configuration slots in the standard packs conservatively replace each other; external rules can describe independent slots. Underlying digest/cipher objects are linked, but general wrapper composition is not normalized into new algorithm identities.

### Phase 10: advanced bounded interprocedural analysis (Stage 3 extension)

Enable the optional analysis with the existing classpath/boundary API:

```kotlin
import net.codesup.cbom.analysis.InterproceduralOptions
import net.codesup.cbom.scanner.AnalysisBoundary

val plan = CryptoLibraryIdentification.identify(
    classpath,
    boundary = AnalysisBoundary(
        interprocedural = InterproceduralOptions(enabled = true),
    ),
)
val result = ClasspathScanner().scan(plan)
```

The scanner indexes invocation signatures in the effective client scope and selects a backwards slice from the physical crypto call sites. Potential virtual targets in this slice only help select roots; the analyzer does not treat the classpath's known implementations as exhaustive. Alternatively, explicitly supply client entrypoints (see below). The selected roots are analyzed with ASM, seeding callee operands from the caller (including category-2 JVM slots) and summarizing return values/aliases. A separate flow pass propagates the state of passed and returned objects on normal exits. This can correlate an RSA factory in one JAR, a configuration helper in another method and the caller's subsequent key-generation operation. Repeated allocations remain summary objects, exceptions conservatively weaken affected state, and unknown helpers still invalidate escaped references.

Phase 10 supports the following additions:

- Allocation-driven virtual and interface dispatch. Exact `NEW` types survive local aliases, joins, helper arguments and returned objects. A public concrete body or an unambiguous inherited/default body can be evaluated when that receiver type proves the selection. An unknown receiver remains unknown even if the classpath has only one known implementation. Multiple possible bodies receive distinct conditional contexts; normal return values and effects are joined. If another possibility remains opaque, allowlisted return candidates may remain `Partial` and unaffected references are not treated as definitely configured.
- Bounded recursive and mutually recursive summaries. A contextual worklist reuses ASM frame execution but prunes conditional integer/null branches and switch edges only when the non-conditional abstract operands prove the outcome. This resolves small terminating recursions, including returned factory objects and state effects, without executing application code. Unknown or configuration-derived conditions retain possible edges. Reaching the recursion or depth limit retains an opaque remainder; this is not a general recursive-SCC fixed-point or termination proof.
- Explicit entrypoint contexts. Supplying an exact root confines **contextual** evidence to potential paths from that root; it does not remove any baseline referenced evidence. An absent, excluded or nonconcrete entrypoint produces a diagnostic. Nothing is marked runtime-observed.

For example, the following configuration selects a known application entrypoint (use an exact JVM descriptor):

```kotlin
cbom {
    interprocedural.set(true)
    entryPoints.set(listOf("com.example.App#main([Ljava/lang/String;)V"))
    interproceduralMaxDepth.set(8)
    interproceduralMaxRecursiveVisits.set(4)
    interproceduralMaxDispatchTargets.set(4)
}
```

In a Maven plugin `<configuration>` use `<interprocedural>true</interprocedural>`, `<entryPoints><entryPoint>com.example.App#main([Ljava/lang/String;)V</entryPoint></entryPoints>` and the corresponding scalar settings. The library API accepts `InterproceduralOptions(enabled = true, entryPoints = setOf(MethodSignature("com/example/App", "main", "([Ljava/lang/String;)V")))`.

The existing exact static, constructor, private/final and direct super-call handling remains. An additional, non-JDK target-library helper is eligible only via a matched public API reference and previously traced implementation bodies. Known rule effects take precedence; JDK bodies and unresolved virtual/interface dispatch stay opaque. No implementation library becomes an independent usage root. General heap fields, reference arrays, reflection, lambdas/callbacks, dynamic providers, dynamic classloading, arbitrary branch predicates and general control-dependency provenance are not modeled. Runtime instrumentation is optional future work.

`ScanResult.occurrences` and `implementationTrace` retain the original baseline. `contextualCalls` and contextual findings supplement that evidence, preserving unknown external/unresolved calling possibilities. A physical occurrence keeps its original `physicalId`; a contextual occurrence has a separate `id` based on that physical site and its bounded calling path with caller artifact identities and dispatch choices. `Invocation.context` records the root, call sites, binary method locations, declared root kind and selected virtual dispatch steps where applicable. Dispatch provenance includes the invoked and selected signatures, receiver types and originating allocation sites with binary fingerprints, possible other target bodies and an unknown-alternative flag. `PassedArgument` and `ReturnedValue` link each call boundary, including the target context. Separate candidate contexts for a non-unique or incomplete dispatch are normalized as partial algorithm evidence (`UNCERTAIN_DISPATCH`) rather than definitive links for every body. When all branches agree on the caller's result, that result may still be known. Reaching configuration references and object identities carry their context so the factory/configuration/operation links cannot mix independent invocations. Unknown candidates, weak state updates, missing associations and budget failures remain explicit; only stabilized contextual frames/states are published.

`InterproceduralOptions` defaults to disabled; when enabled the defaults are 6 call edges, 4 visits to a declaration per context, 8 dispatch targets, 4,096 hierarchy root-slice queries, 256 roots, 200,000 indexed helper calls, 2,000 frame and 2,000 receiver analyses, 64 frame variants per method, 8 million estimated cells per pass and 64 MiB selected-body environments. Hierarchy traversal, receiver identities, exceptional edges and local branch-flow work are also bounded. In-memory summaries are keyed by context, abstract inputs and, for receiver state, passed state; discarded after scanning. Budget/recursion cutoff emits `CONTEXT_ANALYSIS_INCOMPLETE` while retaining the baseline; successful bounded recursive summaries do not by themselves imply incompleteness. Partial candidate values are kept separate from proven constants and cannot prune branches or resolve configuration resource paths. Raw values are never exported or persisted; the original allowlist governs disclosure at exact selected API arguments.

### Additional libraries

An external rule pack implements `CryptoRulePack`, gives its stable ID/version and documentation, declares optional resolved component selectors and approved parameter metadata, and supplies exact `CryptoRule` declarations. `cryptoRules` is a small Kotlin DSL for creating rules. A rule can explicitly opt in to a `CallEffect` for fresh factory results, receiver initialization, configuration-slot replacement, or configuration-preserving operations, with explicitly borrowed argument indices if justified. Custom rules without effects default to unknown effects; a rule name alone cannot establish identity or state. The same knowledge base is used for dependency identification, metadata recovery, state analysis and normalization:

```kotlin
val knowledgeBase = StandardCryptoKnowledgeBase.withAdditional(myRulePack)
val plan = CryptoLibraryIdentification.identify(classpath, knowledgeBase = knowledgeBase)
val result = ClasspathScanner(knowledgeBase = knowledgeBase).scan(plan)
```

Unfamiliar libraries can also be added as explicit search targets without a rule pack. Their public API references are discovered and preserved for later rule authoring; semantic normalization requires API knowledge and does not infer a procedure from method names alone. Conflicting rules for the same signature/specificity remain explicitly ambiguous. Re-normalizing existing approved evidence requires no bytecode rescan; newly approved values or changed receiver effects require a rescan.

### Reference definitions and optional sources

The shared canonical definitions use a curated subset of [CycloneDX `cryptography-defs.json`](https://github.com/CycloneDX/specification/blob/master/schema/cryptography-defs.json) (registry snapshot dated 2026-02-24), JDK standard/provider names and NIST OID registration. The registry supplies family and variant naming conventions, primitive vocabulary and curve aliases such as `secp256r1`/`prime256v1` → `nist/P-256`. It does not supply JVM signatures, argument roles or usage evidence. The current mappings are versioned in the rule packs and work offline; direct ingestion of a pinned registry and export validation can be added independently. Internal key-type and key-generation identities are not asserted to be CycloneDX primitive values.

Optional source JARs could improve future rule authoring and name enrichment: match exact resolved binary coordinates/version and class/method signatures, recover stripped parameter names from declarations and use Javadoc for documented parameter roles, units and defaults. Source material would remain an optional evidence-enrichment input, never a separate source of usage roots or an excuse to execute code. It cannot prove the runtime path or recover the caller's inlined constant names unless matching caller source is also available.

## CycloneDX CBOM export

The standalone `cyclonedx-export` module generates [CycloneDX 1.7 JSON](https://cyclonedx.org/docs/1.7/json/) using the pinned `cyclonedx-core-java` 13.1.0 library and validates against its bundled 1.7.1 schema and registry subschemas, without accessing the network. The public API consumes the normalized inventory and artifact provenance, independent of Gradle, Maven, ASM or Mnemosyne.

```kotlin
import net.codesup.cbom.analysis.ComponentIdentity
import net.codesup.cbom.export.CbomExportInput
import net.codesup.cbom.export.CycloneDxExporter
import net.codesup.cbom.export.ExportDiagnostic

// result is a ScanResult from ClasspathScanner.
val input = CbomExportInput(
    application = ComponentIdentity("com.example", "my-app", "1.0", "pkg:maven/com.example/my-app@1.0"),
    inventory = result.cryptoInventory,
    artifacts = result.artifacts.map { it.provenance() },
    diagnostics = result.diagnostics.map { ExportDiagnostic(it.code.name, it.location, it.message) },
)
val cbomPath = CycloneDxExporter().write(input) // build/reports/cbom.json
```

`generate(input)` returns validated JSON without writing it; `write(input, path)` validates before atomically replacing the destination. A single matching `APPLICATION` artifact becomes the metadata component, or the caller can explicitly specify `applicationArtifact` when needed. Other scanned artifacts are software components with supplied coordinates, PURL and SHA-256 where available; class-directory hashes are identified as aggregates of class entries. Traced JDK image findings reference a versioned JDK platform component. No PURL is guessed from a file name. Explicit direct software relationships may be supplied using `SoftwareDependency` with `SoftwareReference.Application` or `SoftwareReference.Artifact` endpoints. The flat classpath does not imply direct dependencies, and a native composition records unknown dependency completeness.

Known, alternative and partial candidate algorithms become distinct, deduplicated `cryptographic-asset` components with stable references, native `cryptoProperties` and evidence occurrences. Only supported schema enums are written: e.g. SHA-256 is `hash`, AES-GCM is `ae`/ `gcm`, and TLS 1.3 is a `protocol`. Registry-unsupported family and curve identifiers remain in the canonical evidence property; requested key types and key-generation algorithms are not claimed to be key material or unsupported primitives. Configured sizes stay on their specific findings rather than globally modifying the factory's algorithm identity. Native cryptographic functions require known candidate evidence; cipher direction is exported only when the operation has a proven configuration. An occurrence stores the artifact/class location and caller symbol, with optional debug source line. Its instruction ordinal is not falsely represented as a binary file offset.

### Evidence and uncertainty contract

All additional evidence uses ordinary CycloneDX string-valued properties with the prefix `net.codesup.cbom:`. JSON-valued properties contain a JSON object or array encoded as the property value. Names can repeat, so consumers should collect all properties with the relevant name.

| Property | Location and value |
|---|---|
| `evidence-version`, `evidence-scope` | BOM scope `REFERENCED_ONLY`. Format versions `1` baseline, `2` contextual, `3` configuration-derived, `4` symbolic field and inline string-list, `5` allocation dispatch and contextual extensions, `6` composed configuration provenance |
| `artifact` | Software component: artifact identity, location, hash scope, classpath role and JDK version |
| `algorithm`, `candidate-certainties` | Crypto component: canonical internal definition and the set of finding certainties |
| `finding` | BOM: one JSON record per finding, including candidate refs, exact signatures, original arguments and their names/origins, algorithm status/reason, rule version, receiver correlation, effective parameters and linked finding/root IDs |
| `unclassified` | BOM: one JSON record per unclassified occurrence, with invocation/provenance and reason |
| `rule-pack`, `diagnostic` | BOM: versioned rule-pack metadata and scan diagnostics |
| `dependency-graph` | BOM: `partial`; direct software edges are only supplied by the caller |

Native evidence occurrences have unique BOM references and JSON `additionalContext` linking their finding ID, artifact BOM reference, certainty and instruction ordinal. Only known candidates produce software-to-crypto `dependsOn` links; alternative/partial-only candidates remain identifiable as candidate evidence, not definitive dependencies. No `provides` relationship or runtime usage is inferred from library presence. Unresolved or non-applicable findings and unclassified calls remain available in the evidence properties without fabricating algorithm assets.

For versions 2–6, consumers can group findings by `occurrence.physicalId` to count physical sites without double-counting contextual observations. The unique contextual occurrence IDs and contextual sites distinguish alternative calling paths, including artifact fingerprints of caller methods. Native occurrence additional context carries the physical ID and calling context as well. Version 3 additionally uses argument evidence status `CONDITIONAL` with approved `values` and `runtimeOverridePossible: true`, and `CONFIGURATION_READ` origins. Algorithm candidates derived from conditional metadata are partial and must not be interpreted as proven runtime procedures. The CycloneDX schema version remains 1.7.

Evidence version 4 additionally supports `SYMBOL` (`field.owner`, `field.name`, `field.descriptor`, with `SYMBOLIC_REFERENCE` provenance) and `TEXT_LIST` (ordered `values`, with literal origins). A `KNOWN` list of simultaneously enabled choices is distinct from `ALTERNATIVES` of argument values; protocol candidate normalization may separately describe possible selections. Versions 1–3 remain applicable if neither new evidence representation appears.

Evidence version 5 adds optional `rootKind: DECLARED_ENTRYPOINT`, structured `dispatches` (including `allocations`, `selected`, `candidateTargets`, `hasUnknownAlternative`, and the physical call depth/site) to contextual provenance, and argument evidence status `PARTIAL` with approved `values` and reason `UNRESOLVED_HELPER_ALTERNATIVE`. Normalized partial algorithm candidates can carry reason `UNCERTAIN_DISPATCH`. The highest required evidence version is selected when new information appears anywhere in a finding's context or nested operand/receiver origins; older documents remain readable. The overall evidence scope remains `REFERENCED_ONLY` and the selected entrypoint is not a claim of runtime execution.

Evidence version 6 adds `CONFIGURED_RESULT` source sites, bounded `orderedObjects` at selected list operands, and operation findings with `algorithmSource.kind = CONFIGURATION`. Each source path names the original configuration finding and the ordered intermediate finding IDs. For JSR 105, `referenceDigests` records each proven position with its own algorithm status and source paths. Its `precomputed` field identifies references constructed with a supplied digest, with `null` for ambiguity. The evidence scope remains `REFERENCED_ONLY`, and the CycloneDX schema version remains 1.7.

Santuario DOM uses `referenceDigests` for ordered `XMLSignature.addDocument()` calls that reach `sign()` or `checkSignatureValue()`. Escaped signatures or DOM views weaken the receiver evidence. An ambiguous reference count leaves the ordered list unresolved. For Santuario StAX, `processOutMessage()` reports the signature and per-part digest settings on a proven outbound signing configuration. The returned writer processes XML later, so the finding carries no signing function claim and the part indexes refer to configuration order. Inbound algorithms supplied by XML remain unresolved.

Each generation assigns a fresh UUID serial number, as recommended by CycloneDX 1.7 and required by the CBOMkit 2.3.0 viewer. Evidence, component references and ordering are deterministic for equivalent inputs. API callers can provide an explicit `CbomExportInput.serialNumber` for controlled reproducibility tests. Timestamps remain optional. Local artifact paths are intentionally preserved as provenance, so review their suitability before distributing a CBOM. The exporter only serializes the approved evidence model, not actual keys, passwords, IVs, tokens, payloads, general array contents or undisclosed constants. A rule pack must continue to apply the non-secret metadata allowlist when creating evidence.

The live repository tests verify complete JSON storage round trips against CBOMkit 2.4.0 on Cressida or the VPS. Schema conformance alone does not establish interoperability with other deployments or guarantee frontend rendering of custom evidence; the local CBOM remains the authoritative evidence record.

## Upload an existing CBOM to Mnemosyne

The `cbomkit-client` module implements the upload transport independently from analysis and generation. Its reference contract is the [CBOMkit 2.3.0 OpenAPI specification](https://github.com/cbomkit/cbomkit/blob/2.3.0/openapi.yaml), corroborated by the [release's HTTP integration test](https://github.com/cbomkit/cbomkit/blob/2.3.0/src/test/java/com/ibm/presentation/api/v1/database/CBOMResourceTest.java): send the original JSON document as the body of `POST /api/v1/cbom/{projectIdentifier}`, with `Content-Type: application/json`. HTTP 200 is the documented acknowledgement. The identifier is encoded as one UTF-8 path segment (including any embedded slashes and reserved characters). The upstream [store handler](https://github.com/cbomkit/cbomkit/blob/2.3.0/src/main/java/com/ibm/usecases/database/commands/StoreCBOMCommandHandler.java) replaces an existing record under that identifier; prefer a versioned PURL over an unversioned project name.

### CBOMkit live verification

The opt-in suite defaults to the [Cressida deployment](local-cbomkit/kubernetes/README.md). Run it from the Fornax network with:

```shell
./gradlew :cbomkit-client:liveIntegrationTest
```

To run against the [VPS deployment](local-cbomkit/vps/README.md), export `CBOMKIT_BASIC_USERNAME` and `CBOMKIT_BASIC_PASSWORD` in the environment, then run:

```shell
CBOMKIT_TARGET=vps ./gradlew :cbomkit-client:liveIntegrationTest
```

The suite checks CycloneDX 1.7 and 1.6 uploads and complete storage round trips. Each run leaves two synthetic records under unique versioned identifiers on the selected server. Ordinary builds use loopback mock servers for upload verification. The [local Compose deployment](local-cbomkit/README.md) remains available for development.

### Explicit standalone build step

Use the already generated `build/reports/cbom.json` or configure another file. For a bearer-authenticated deployment, have the CI secret store inject `CBOMKIT_BEARER_TOKEN` into the process environment and run:

```shell
CBOMKIT_BASE_URL=https://cbomkit.example.org \
CBOMKIT_AUTH_MODE=bearer \
./gradlew :cbomkit-client:uploadCbom --no-configuration-cache
```

The task has no dependency on scanning or CBOM generation. It is not invoked by `build`, `check` or any test; Gradle configuration caching is disabled for this publication task. The program performs local schema validation before contacting the server. It validates CycloneDX 1.6 or 1.7 using the existing pinned schema library, then sends the same bytes without conversion or file modification. The file is snapshotted for retries (maximum 128 MiB by default).

| Environment variable | Purpose / default |
|---|---|
| `CBOMKIT_BASE_URL` | Required HTTP(S) server root, including optional deployment mount prefix, **not** the API path. HTTPS required except loopback/localhost or explicit opt-in. |
| `CBOMKIT_CBOM_FILE` | Existing CBOM file; default `build/reports/cbom.json` relative to the project root. |
| `CBOMKIT_PROJECT_IDENTIFIER` | Raw, not URL-encoded storage identifier; if omitted, the versioned PURL of `metadata.component` is required. |
| `CBOMKIT_AUTH_MODE` | `none` (default), `bearer`, `basic` or `header`. |
| `CBOMKIT_BEARER_TOKEN` | Bearer credential for bearer mode. |
| `CBOMKIT_BASIC_USERNAME`, `CBOMKIT_BASIC_PASSWORD` | Credentials for Basic authentication mode. |
| `CBOMKIT_AUTH_HEADER_NAME`, `CBOMKIT_AUTH_HEADER_VALUE` | One custom authentication header in header mode. |
| `CBOMKIT_AUTH_HEADERS_JSON` | Alternative to the single custom header: a JSON object mapping one or more header names to secret string values. |
| `CBOMKIT_CONNECT_TIMEOUT_SECONDS`, `CBOMKIT_REQUEST_TIMEOUT_SECONDS` | HTTP connection and request deadlines; defaults 10 and 60 seconds. |
| `CBOMKIT_MAX_ATTEMPTS` | Default 3, including the first POST; 1 disables client retries, maximum 10. |
| `CBOMKIT_INITIAL_BACKOFF_MS`, `CBOMKIT_MAX_BACKOFF_MS` | Bounded exponential backoff; defaults 250 and 10000 milliseconds. |
| `CBOMKIT_RETRY_AMBIGUOUS_FAILURES` | Default `false`; see retry policy below. |
| `CBOMKIT_ALLOW_INSECURE_HTTP` | Default `false`; explicit trade-off for a non-loopback HTTP deployment. |
| `CBOMKIT_MAX_CBOM_BYTES` | Maximum in-memory snapshot size; default 134217728 bytes. |
| `CBOMKIT_SPEC_VERSION` | Optional local version restriction (`1.6` or `1.7`); by default both are accepted. |

The upstream OpenAPI document does not prescribe an upload authentication scheme. The configurable modes support deployments that protect their API with a gateway or proxy. Credentials are supplied at runtime rather than through build flags or command-line arguments. Never enable HTTP wire/header logging when using real credentials. Redirects are not followed; the platform's normal TLS certificate and hostname checks remain enabled. Plain HTTP uses HTTP/1.1 to avoid cleartext HTTP/2 upgrade requests through the proxy.

### Library API

```kotlin
import net.codesup.cbom.client.MnemosyneClient
import net.codesup.cbom.client.MnemosyneConfig
import net.codesup.cbom.client.UploadAuthentication
import java.net.URI
import java.nio.file.Path

val config = MnemosyneConfig(
    baseUrl = URI.create("https://cbomkit.example.org"),
    authentication = UploadAuthentication.Bearer {
        requireNotNull(System.getenv("CBOMKIT_BEARER_TOKEN"))
    },
)
val receipt = MnemosyneClient(config).use {
    it.upload(Path.of("build/reports/cbom.json"))
}
```

The library also supports an explicit identifier argument, Basic authentication, multiple custom-header suppliers, configurable `RetryPolicy` and timeouts. The client can be reused for several explicit uploads until closed. `UploadResult` contains the HTTP status, identifier, attempt count, SHA-256 and size of the submitted snapshot. `MnemosyneUploadException` reports a sanitized failure kind, status code when available, attempts, retry stop reason and delivery status: `NOT_SENT`, `REJECTED` (HTTP rejection; not a rollback guarantee) or `UNKNOWN` (may have been stored). Server response bodies, raw parser exceptions and credentials are not included in error messages.

### Retry and interoperability policy

By default only HTTP 429 and failures establishing a connection are retried. Honor valid `Retry-After` delay-seconds or HTTP-date values; if the specified wait exceeds the configured maximum, fail instead of retrying early. Because repeating a storage POST may replace a record and create a new server-side UUID, request timeouts, other possibly delivered transport failures and transient HTTP 408/500/502/503/504 responses are **not** automatically replayed unless the caller explicitly enables `retryAmbiguousFailures`. Authentication/validation errors, other terminal statuses, redirects, TLS failures and interruption are not retried. When an opted-in replay succeeds, the receipt still flags a potentially committed earlier attempt. On uncertain failures, inspect the stored record before retrying manually if duplicate replacement matters.

The mock integration tests run an ephemeral local HTTP server and verify the exact Phase 5 CBOM payload (including evidence), encoding, authentication, retries, rejection, timeout, redaction and local file integrity. The reference release's published test uses CycloneDX 1.6; acceptance and full evidence round-trip of our 1.7 CBOM have not yet been verified against a deployed 2.3.0 instance. Before production use, confirm the actual deployment's API/version, upload a disposable versioned fixture, retrieve it and compare the assets, references and evidence properties, including their Coeus presentation. No live-server operation or schema downgrade is performed automatically.

## Persistent analysis cache (Phase 7)

Caching is optional and disabled by default. Give the scanner a local cache directory to reuse evidence across builds and processes:

```kotlin
import net.codesup.cbom.cache.*
import net.codesup.cbom.scanner.ClasspathScanner
import java.nio.file.Path

val cache = PersistentAnalysisCache(Path.of("build/cbom-cache"))
val scanner = ClasspathScanner(cache = cache)
val result = scanner.scan(plan) // same dependency identification plan as for uncached scans
println(result.cacheStatistics)

// Explicit cold scan without reading or writing cache entries.
val uncached = scanner.scan(plan, cacheMode = CacheMode.BYPASS)
```

The cache stores versioned, typed declaration records, approved client invocation evidence and helper-call references, reached implementation-method evidence, and complete contextual invocation evidence. It does not store raw class bytes, unapproved argument values, Stage 3 abstract-value summaries, final inventories or CBOMs. Boundary construction, rooted graph traversal, normalization and export still run on every scan.

The declaration index is relocatable and keyed by binary content, class-file selection, size limit and scanner implementation. Evidence that depends on resolution uses the complete ordered classpath including paths, binary content hashes, component identities and roles, plus target selectors, implementation boundary, Java release, scanner/JDK identities, rule/effect fingerprints, metadata allowlist and analysis limits. Thus a changed caller or cross-artifact helper invalidates dependent evidence; moved identical JARs can reuse declaration indexes but regenerate path-qualified evidence. This first implementation deliberately favors conservative invalidation over fine-grained dependency tracking. Loaded scanner binaries and the JDK image are assumed immutable for the life of the scanner process. Custom bytecode analyzers must opt in with a stable `cacheIdentity` covering their configuration and obey the same evidence disclosure contract.

| Mode | Behavior |
|---|---|
| `READ_WRITE` (default when configured) | Read complete matching entries; publish new ones |
| `READ_ONLY` | Read entries, compute misses without publishing |
| `REFRESH` | Ignore stored entries and publish fresh complete results |
| `BYPASS` | No persistent cache reads or writes |

`result.cacheStatistics` reports per-layer hits, misses, writes, invalid entries, I/O failures, skipped incomplete or oversized results and refresh bypasses. These counters do not affect the inventory or CBOM. `cache.clear()` removes only committed entries in the cache's version-specific namespace. No unrelated files are deleted. The entry and pending-write size limits are configurable; no automatic disk eviction is implemented yet.

Entries are written atomically and checked for schema/key/completeness, length, checksum, typed decoding and current disclosure policy. Corrupt or unreadable entries fall back to analysis. Incomplete passes (including Stage 3 budget/recursion diagnostics) are not reused as complete evidence. Legitimate unknowns and alternatives remain cacheable. The classpath is rehashed before using/publishing cached results; if it changed, the scan is repeated without caching and a diagnostic is emitted. Build adapters should nevertheless provide stable input artifacts. The local cache must be writable only by trusted users/processes: checksums resist accidental corruption, not deliberate forgery by a writer. The cache is not an authenticated shared-cache protocol.

## Build

The build uses the Gradle wrapper, Kotlin/JVM with a Java 25 toolchain, shared conventions in `buildSrc`, and a centralized dependency version catalog in `gradle/libs.versions.toml`.

```shell
./gradlew projects
./gradlew build
./gradlew check
./gradlew :classpath-scanner:test --rerun-tasks
```

The scanner, exporter, and upload client do not depend on Maven or Gradle APIs at runtime. Both build-tool integrations depend on these shared libraries rather than implementing analysis themselves.

The scanner test task builds Java and Kotlin fixtures targeting Java 8, resolves a dedicated production-like runtime classpath (including the real Bouncy Castle provider), passes Gradle's resolved component identities, assembles an extra API JAR and lists fixture calls, implementation trace counts and normalized inventory counts. Regression tests verify aliases/OIDs, parameter provenance, uncertainty, additional rule packs, and exclusion of uncalled implementation methods. The Phase 5 integration test exports this same inventory and validates it against the pinned CycloneDX schema. Exporter unit tests additionally check rejection of invalid input/schema violations, atomic output, reference integrity, uncertainty and reproducibility. The Phase 6 mock HTTP suite can be run with `./gradlew :cbomkit-client:test`; it requires no credentials or deployed services. The scanner consumes the resolved artifact paths without loading their classes.

The Phase 7 cache suite exercises reopened stores, identical semantic and CycloneDX output, changed helper bytecode, classpath ordering and relocation, target release, rule and configuration invalidation, recovery from corrupt entries, bypass/refresh/read-only, cache I/O and size limits, incomplete evidence, redaction and changes to inputs during a scan.

Phase 8 adds offline Gradle TestKit builds and Maven CLI integration tests (`mvn` on PATH, or `CBOM_MAVEN_EXECUTABLE`; CLI tests skip if Maven is not installed). Tests use compiled fixture-only JARs and private repositories, check schema validity, test/provided scope exclusion, real direct/transitive dependencies and project provenance, provided inputs, rooted crypto API discovery, cache reuse, previous-output preservation and explicit mock uploads of the exact generated bytes. The Maven suite also copies the actual [JCA/JCE and Bouncy Castle example](examples/maven-jca-bouncycastle/README.md) into a temporary project and executes its `process-classes` lifecycle. It verifies canonical assets, parameter evidence, receiver correlation, contextual findings, rooted implementation provenance and conditional configuration candidates. Changes to the supplied resource and explicit system-property map must change the candidate evidence without asserting runtime certainty; changes to the scanner's ambient system properties must not. Configuration tests verify mutation/escape and exception conservatism, safe classpath lookup, provenance, redaction, and fresh evidence despite cache hits on declaration indexes. The private Maven test repository contains the real compiler, resources and CBOM plugin JARs and their Gradle-resolved runtime closures (flattened only for the offline test); the generated CBOM plugin publication POM and descriptor are tested separately. Initial Gradle dependency resolution must populate the pinned fixture artifacts before an offline check. The tests never modify the user's Maven local repository or the checked-in example.
