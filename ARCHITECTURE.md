# JVM Bytecode Cryptographic Bill of Materials (CBOM) Extractor

Status: Phases 1–10 static scanner, rules, export and integrations implemented, with live CBOMkit storage compatibility verified; optional runtime instrumentation and more general heap analysis remain future work.

## 1. Purpose and design principles

`cbom-extract` identifies cryptographic assets and usages in compiled JVM applications and their direct and transitive runtime dependencies. It produces a CycloneDX CBOM independently of CBOMkit's source scanners, so Java, Kotlin, Scala and other JVM languages can be inventoried even when source code is unavailable. Mnemosyne is the initial downstream repository, not a dependency of the analysis engine.

The system must preserve three invariants:

1. Generic bytecode analysis is independent of cryptographic API knowledge.
2. Every finding can be traced to the artifact and bytecode location that supports it.
3. Unresolved or ambiguous parameters remain visible; absence of evidence must never be reported as evidence of absence.

This document describes the intended system, not an assertion that all capabilities already exist. Implement the phases incrementally in the existing Kotlin/Gradle project, retaining the Gradle wrapper, version catalog and shared `buildSrc` conventions. Avoid replacing unrelated scaffold or code.

## 2. End-to-end strategy

The original five-step workflow is the primary integration contract:

1. A test fixture assembles a production-representative application classpath.
2. Resolve and identify cryptographic API dependencies; separate the search targets from the client-side search scope. Scan the scope for calls to the targets and trace only the reached implementation methods.
3. Recover the arguments and configuration of those calls from bytecode.
4. Interpret the calls and their parameterization using documented API semantics; normalize the cryptographic procedure and collect the information required for a CBOM entry.
5. Write a CycloneDX CBOM; a separate, explicitly invoked build step uploads that artifact to Mnemosyne.

```text
Build-system dependency resolution (application + runtime dependencies)
    |
    v
Crypto library identification --> search targets / implementation boundary
    |
    v
Search scope (application + non-crypto dependencies)
    |
    v
Classpath scanner --> client API references --> rooted implementation trace
    |
    v
ASM analysis engine --> calls, abstract arguments, object state
    |                         ^
    |                         | API rules / documentation
    v                         |
Normalized cryptographic inventory + occurrences + diagnostics
    |
    v
CycloneDX exporter --> validated local CBOM JSON
    |
    +--> optional artifact repository (e.g. build classifier cbom)
    |
    +--> separate upload task --> Mnemosyne --> central analysis / compliance
```

Scanning and exporting must work entirely offline. Uploading must neither be required for a successful scan nor happen implicitly during tests.

## 3. Classpath input and provenance

Expose a build-tool-independent `Classpath` abstraction accepting an ordered list of explicitly selected artifact files and class directories, optional component identities/dependency metadata, a target Java release, and scan filters. The original fixture, Gradle and Maven adapters use the same contract; a later CLI can use it directly.

Implemented Phase 1 API (the build tool constructs the classpath):

```kotlin
@Test
fun discoverCalls() {
    val plan = CryptoLibraryIdentification.identify(
        productionClasspath,
        additionalApiDependencies = listOf(ApiTarget.Dependency("com.example", "example-api")),
    )
    val result = ClasspathScanner().scan(plan)
    result.occurrences.forEach { println(it) }
    result.implementationTrace.publicApiCalls.forEach { println(it) }
}
```

Use Gradle's resolved production runtime classpath and compiled main output or Maven's production runtime equivalent. The implemented API accepts `ClasspathEntry` values containing a path, optional build-tool component coordinates/PURL, and classpath role. It never consults a context classloader. The fixture resolves an isolated runtime configuration and uses Gradle's resolved component identities, excluding test infrastructure and scanner dependencies. The build adapter is responsible for filtering test classes and dependencies.

### Search targets, search scope and implementation boundary

Classic build-system dependency resolution is the preliminary step. The resolved component coordinates identify cryptographic libraries against an extensible catalog (initially `org.bouncycastle` plus user-configured dependency coordinates). Dependency resolution proves presence, not use. `CryptoLibraryIdentification` produces an `ApiAnalysisPlan` containing the full resolved classpath, `identifiedLibraries`, `searchTargets` (selected public APIs) and `searchScope` (the application and non-crypto dependency artifacts). The full classpath is indexed for declaration resolution; only the search scope provides independent discovery roots. `AnalysisBoundary` can include implementation-only supporting artifacts or packages, or restrict client roots. Implementation classification wins over search scope. Package-/filename-based target selection remains available for explicitly configured classpaths without coordinate metadata.

| Classpath element | Treatment |
|---|---|
| Production application classes | Search scope |
| Direct and transitive non-crypto runtime JARs | Search scope, even without source |
| Identified cryptographic API JARs | Search targets; implementation bodies traced only from client calls |
| Test classes, fixtures and test-only dependencies | Exclude by default |
| Application server/runtime-provided libraries | Optional explicit inputs; e.g. Payara Micro distribution |
| JDK cryptographic APIs and implementations | Search targets from the running JDK; scoped implementation methods traced from client calls, optionally opaque |
| Native libraries | Report as outside bytecode scope |

Read directory class files and JAR entries with ASM without defining classes, initializing classes, running artifact code, or resolving dependencies over the network. Record each artifact's identity, SHA-256 digest (deterministic content digest for class directories), optional package URL (PURL), version and origin. Prefer resolved build metadata over guessed coordinates; do not fabricate PURLs. Preserve classpath ordering and duplicate class provenance; report shadowed classes and select effective classes consistently for resolution. Shadowed classes are not discovery roots. Account for multi-release JARs by selecting the highest applicable version for the configured Java release. Detect unsupported nested archives, unreadable artifacts and unsupported class versions; record omissions rather than quietly claiming complete coverage. Bound archive intake, memory and analysis time; analyzed inputs are untrusted.

## 4. ASM bytecode analysis engine

Start with ASM (`ClassReader`, tree `MethodNode`, `Analyzer`, and a custom `Interpreter`), isolating ASM-specific types inside the analysis implementation. The engine enumerates class and method metadata, invocation instructions, instruction indices and optional debug line numbers, then supplies generic abstract values and receiver identities to API rules. Match calls by internal owner, name, JVM method descriptor and invocation kind; resolve hierarchy-aware matches where evidence permits. Never use reflective loading to resolve analyzed classes.

### Stage 1 — Call sites and immediate constants

Recognize invocation instructions and argument slots from method descriptors. Recover immediate literals conservatively, including common `LDC` and integer constant instructions, without assuming the previous instruction always pushes the argument. Account for receiver and category-2 values. For example, `MessageDigest.getInstance("SHA-256")` establishes a referenced SHA-256 factory call. If recovery fails, still emit the recognized call with unknown arguments.

Implemented Phase 1: a two-pass classpath scan indexes declaration visibility and exact signatures, then inspects only search-scope class files using ASM. Targets are exported JDK cryptography namespaces, Bouncy Castle public declarations, or selected resolved JARs (by path, filename or component coordinates). Calls are matched by exact signature; unambiguous inheritance is supported without claiming actual virtual dispatch. `ArgumentEvidence` distinguishes `Known`, `Alternatives`, `Unknown`, and `NotDisclosed`; only explicitly approved non-secret values are returned. The JDK signature index comes from the scanner JDK's runtime image; target-release differences generate diagnostics. Binary-only Java 8 fixtures, a real Bouncy Castle JAR and additional API JAR test the public input contract.

### Rooted implementation tracing (implemented)

Every client-to-API call occurrence seeds a bounded method-level trace. Follow the resolved declaration into the implementation boundary, then follow relevant direct calls including private helpers and calls to other selected APIs. Methods outside the boundary do not become trace roots; uncalled methods in identified crypto libraries are not inspected for usage. A shared, cycle-safe call graph retains every entry point, caller/callee edge, class-entry provenance and method analysis status. A possible declared virtual body is explicitly distinguished from a statically bound declaration. Abstract/native methods, unresolved calls and depth/method limits remain visible as incomplete evidence. The JDK trace reads selected crypto packages and implementation namespaces from `jrt:` as an optional body source; it does not speculate about dynamically selected providers. `publicApiCallsFrom(entryPoint)` recovers the implementation-side public API evidence reachable from a given client occurrence.

CBOM construction must use the client occurrences and only their root-linked implementation paths. This prevents a large provider library from making every algorithm it offers appear as an application usage. The baseline graph remains declaration-level, not a path-condition-sensitive execution trace. The optional Phase 10 contextual pass follows exact calls and allocation-proven virtual targets with conservative alternatives; declared client entrypoints can constrain contextual roots without dropping physical references. It does not prove runtime reachability or resolve arbitrary virtual dispatch.

### Stage 2 — Intraprocedural abstract interpretation

Implemented Phase 2: ASM's control-flow frames and a custom abstract interpreter model stack/local constants, primitive arithmetic, bitwise operations, conversions and increments, array length (not contents), selected pure JDK string/number methods, provably non-escaping Java 8/Kotlin string-builder chains, modern `StringConcatFactory` recipes, and static-final fields from the effective classpath. `ConstantValue` attributes are not trusted if an initializer overwrites them; a bounded straight-line pure initializer with single assignments can be summarized without executing it. Mutable fields, arbitrary methods, complex initialization and dynamic inputs remain unknown. A bounded finite-set domain propagates alternatives through supported operations; unknown inputs dominate joins and widening handles loops. Names and value provenance are tracked separately and bounded, so missing debug info or excess evidence does not erase the invocation. This analysis runs in client code and in reached implementation methods while respecting the boundary.

### Human-readable parameter evidence (implemented)

The `InvocationArgument` model preserves JVM position and descriptor, approved value evidence, optional formal `parameterName` with its metadata source (`METHOD_PARAMETERS` or `LOCAL_VARIABLE_TABLE`), and a bounded `origins` set containing literal instruction locations, actual field signatures and field-value derivation, named caller locals, caller parameters and computation instructions. `semanticLabels` can attach documented constant names to approved values (for example `Cipher.ENCRYPT_MODE`) independently of actual origin. Never infer that an inlined literal came from a particular constant field merely because a value matches. If names were stripped or optimized out, leave them absent; retain positions/descriptors. Raw literal contents, intermediate values and secret-bearing objects are not serialized. Later normalization and CBOM export should retain the useful provenance and respect the approved-metadata boundary.

### Receiver-state correlation (implemented Phase 4)

The generic `analysis-api` defines `ObjectIdentity` (method, real instruction index, allocation or fresh factory result), `ObjectStateEvidence` and `CallEffect`. ASM's abstract values propagate bounded reference-identity sets through locals, stack copies and casts. `ReceiverFlow` runs a second monotone worklist over the same normal/exceptional control-flow graph to associate each candidate with reaching creation and configuration calls. A singleton non-summary receiver receives a replacement update to its explicitly modeled configuration slot; ambiguous receivers receive weak updates preserving old and new call sites (including possible absence). Loop allocation sites summarize multiple possible instances. The state is captured at invocation entry, before a configuration or operation takes effect. Unknown receivers, field/array stores, possible argument escapes and exceptional effects conservatively invalidate or weaken affected state, not the underlying discovered occurrence. No scanned code is evaluated.

Rules describe effects for exact signatures; custom rules default to unknown effects and must opt into fresh-object, initialization, configuration replacement, preservation or borrowed-argument contracts. The same rule selection is used by discovery and normalization, including ambiguity handling. Standard rules use a conservative shared initialization slot; independently replaceable slots can be modeled explicitly by additional packs. Limits bound reference sets (8), reaching call sets (16), tracked object identities (128) and transfers (50,000) per method. If analysis cannot finish, retain raw invocations and report incomplete receiver analysis.

The second `CryptoKnowledgeBase` pass resolves local reaching call-site references to finding IDs strictly within the same physical artifact/class/method; with Stage 3 it resolves fully qualified contextual sites instead. `ObjectCorrelation` preserves candidate identities, creation and configuration links, possible absence, invalidation and repeated-site flags, and links argument objects to their creation evidence. For an unlinked operation/configuration with a proven factory, it resolves the requested algorithm with `AlgorithmSource.Receiver`; finite alternatives and partial evidence remain explicit. It does not override independently known API-type algorithm facts or manufacture provider defaults. Known reaching configuration parameters are represented as `ParameterLink` values that retain the original normalized parameter, source finding ID and intermediate configuration finding IDs for linked parameter specifications. Configured sizes and other parameters are separate from the canonical factory algorithm, available to the exporter as evidence. Branch-dependent calls remain alternatives; a definite effective parameter list is not flattened across distinct candidates or uncertain configurations.

The baseline fixtures demonstrate `KeyPairGenerator.getInstance("RSA")` → `alias.initialize(3072)` → `generateKeyPair()`, reinitialization, independent generators, conditional/ambiguous references and configuration, external and escaping receivers, exceptions, loops, JCA GCM and BC RSA parameter specifications, and BC parameterized digests used via an interface. The analysis reports referenced use and possible reaching configuration, not successful runtime operations.

### Stage 3 and Phase 10 — Bounded interprocedural analysis

The optional `AnalysisBoundary.interprocedural` configuration uses `InterproceduralOptions(enabled = true)` to retain the baseline and add contextual findings. The scanner indexes calls in effective client classes and walks a backwards slice from physical client API sites; potential virtual bodies contribute candidate root-selection edges only. Select roots with no caller in this slice, with a representative for otherwise uncovered cycles. An optional set of exact declared client entrypoints replaces this heuristic and marks contextual evidence `DECLARED_ENTRYPOINT`, without changing baseline scope. `ExactCallResolver` allows statically resolvable client helpers (static, constructors, private/final or final-class targets and direct super calls), entry through matched public APIs into baseline-reached non-JDK implementation methods, and their eligible reached helpers. Rule-modeled effects and pure library operations take precedence; unavailable bodies and JDK implementation context stay opaque. No target artifact is an independent root.

`ContextualAnalyzer` reuses ASM's frame interpreter with caller-seeded JVM parameter slots and a return summary lookup. It joins actual normal return stack values, retaining scalar constants, alternatives and returned receiver identities. A second receiver-flow pass seeds the passed object state, imports updated argument and returned-object states on normal completion, and invalidates affected state on exceptional/opaque paths. Allocation identities include bounded call context; callee allocations under loops summarize repeated instances. Only the stabilized frames and receiver snapshots are exposed, not provisional worklist iterations. Raw intermediate values remain private and are disclosed only according to the exact API argument allowlist.

`AnalysisContext` records the root method, call path and binary method locations (artifact identity/hash, class entry, component and path). Qualified literal/computation/field origins and `PassedArgument`/`ReturnedValue` retain cross-method value provenance; `ObjectIdentity` and `ReachingCalls.sites` identify the relevant contextual allocation and configuration calls. `CryptoOccurrence.physicalId` retains the baseline identity while contextual occurrence and finding IDs include caller context and artifact fingerprints, independently of local checkout paths. The normalized inventory supplements the original physical findings rather than falsely substituting a caller's inferred inputs for all possible callers. Implementation context must intersect a physical rooted trace; its root IDs identify the actual client API site along the call path. The exporter writes context and physical IDs in standard evidence/additional context and version 2 of the namespaced property contract.

Memoized frames are bounded by method, calling context, and abstract inputs; receiver summaries additionally depend on passed state and repetition. Default limits are 6 call edges, 4 visits per declaration, 8 dispatch bodies, 4,096 virtual root-slice queries, 256 roots, 200,000 indexed calls, 2,000 frame and 2,000 state analyses, 64 variants per method, 8 million estimated frame/state cells per pass and 64 MiB of selected class bytes. Hierarchy and actual local branch-flow work are additionally limited. Exhausted or unavailable summaries conservatively fall back to opaque calls and emit incomplete-analysis diagnostics for budget/recursion/analysis failures. Baseline evidence survives any such failure. All summaries are in-memory only.

**Phase 10 extension:** The abstract reference domain retains exact allocated types from `NEW` through aliases, merges and bounded returns/arguments. `AllocationDispatchResolver` selects public concrete or unambiguous inherited/default bodies from proven receiver types. It never uses the absence of other classpath implementations as closed-world evidence. For several bodies, narrow the receiver only within each conditional child context, then join all normal-return values and state effects. If an alternative is opaque or cut, preserve known receiver candidates but include unknown references and invalidate passed state conservatively. Approved scalar return candidates may remain explicitly `Partial`; they occupy a separate abstract field inaccessible to branch pruning and resource resolution. Normalization uses `UNCERTAIN_DISPATCH` and avoids definite candidate links for a conditional selected body. The dispatch step records invoked/selected signatures, possible bodies, unknown alternatives and actual allocation site/type/caller artifact information. Contextual occurrence IDs include these decisions and remain independent of absolute paths.

`PrunedFrameAnalyzer` uses ASM's frame execution and joins without changing bytecode or instruction ordinals. Proven finite non-conditional integer and null comparisons and switches can omit impossible normal edges; unknown/partial/configuration-dependent conditions retain all possible edges. Exceptional edges remain conservative, and legacy `jsr`/`ret` uses ASM's ordinary subroutine analyzer. Bounded recursive unrolling reuses the call-context value/state summaries; small terminating argument-driven recursions and mutual recursions can now resolve while infinite/dynamic/over-budget tails stay opaque. This is not a general recursive-SCC fixed point, SMT branch analysis or heap analysis. Control-dependent literals do not gain speculative data origins. Declared entrypoints mark possible static contextual paths from an exact in-scope method; neither baseline references nor runtime observation status is changed. Gradle/Maven expose entrypoints and dispatch/depth/recursive-visit bounds. Evidence version 5 preserves dispatch/entrypoint and partial helper-return metadata, including nested return/state provenance; older evidence formats are retained where appropriate. Cache fingerprints include explicit roots and new limits, and cache validation checks selected virtual bodies and allocation provenance.

Tests split compiled Java fixtures into independent client and dependency JARs and exercise Stage 3 argument/return/receiver propagation, Phase 10 inherited/default/public allocation dispatch, partial and complete return joins, state merges including no-op and opaque paths, recursion and switch pruning, configuration candidates, explicit/missing roots, budget limits, redaction, rooted implementation boundaries, persistent cache and schema-valid deterministic CycloneDX 1.7. Both build adapters verify declared entrypoint configuration. Further work includes general heap state, unbounded recursion/SCC summaries, reflection, dynamic providers and optional runtime observation; investigate SootUp or WALA only if justified.

## 5. Extensible cryptographic API knowledge base

Keep API facts in versioned rule modules, independent of bytecode traversal and export. Rules match exactly documented owners/signatures/overloads, interpret arguments by index and type, describe receiver state effects, and emit normalized asset candidates, operations and evidence. Include stable rule IDs, supported library/API versions where applicable, a reference to authoritative API documentation, and positive and negative fixtures. Unsupported overloads or provider-specific behaviors are not inferred by name alone.

Three rule families:

- **Factory rules:** identify cryptographic objects and algorithm/transformation/provider requests.
- **Configuration rules:** enrich state with key length, curve, mode, padding, protocol, parameter specification and similar non-secret properties; distinguish explicitly set values from defaults.
- **Operation rules:** identify uses such as digest, generate, sign, verify, encrypt, decrypt, derive or agree, attaching the evidence and receiver state available at that point.

Use a typed Kotlin rule API/DSL. A conceptual rule for `javax/crypto/Cipher` matches each documented `getInstance` descriptor, extracts the transformation from argument 0, relates supported `init` overloads to the receiver and records `doFinal` as an operation. Exact descriptors, operation mode constants and argument semantics must be covered by tests. Adding a rule for a supported API must not require modifying the generic analyzer or exporter.

| API family | Initial or planned coverage |
|---|---|
| JCA `MessageDigest`, `Signature`, `KeyPairGenerator`, `KeyFactory`, `SecureRandom` | Hash, signature, key types and generation, random generation |
| JCE `Cipher`, `Mac`, `KeyAgreement`, `KeyGenerator`, `SecretKeyFactory` | Encryption, MAC, agreement, symmetric keys, derivation |
| JSSE `SSLContext`, `SSLParameters` | TLS protocol and configuration (dedicated rules) |
| Bouncy Castle Lightweight API | Direct concrete algorithm objects and parameters |
| Google Tink | High-level primitives and configuration |
| Apache Santuario (DOM and StAX) | XML signatures, encryption, key transport and streaming configuration |
| Java XML Digital Signature (JSR 105) | Signature and digest factory parameters, transforms, signing and validation |
| JJWT / Nimbus JOSE | JWT/JOSE algorithms and configuration |

Phase 3 implements `CryptoRulePack`, `CryptoRule`, a typed `cryptoRules` builder and `CryptoKnowledgeBase` in `crypto-rules-api`, with versioned JCA/JCE and Bouncy Castle lightweight rule packs. Exact declaration signatures are matched; an optional concrete invoked-owner selector refines inherited APIs. Factory, configuration, operation and parameter-specification rules reference authoritative API documentation, identify semantic argument roles and produce `ProcedureNormalization`. A rule pack can advertise component selectors for the preliminary dependency resolution step and supply its own approved argument metadata. Unknown target JARs can be inventoried without a pack; their signatures remain unclassified until rules are provided. Same-specificity conflicts are reported as unclassified rather than arbitrarily selecting a rule. Phase 4 extends those declarations with explicit receiver effects and adds state correlation without making ASM depend on specific crypto APIs.

The implemented JCA/JCE pack covers selected digest/signature/cipher/MAC/key-generation/key-factory/agreement/derivation/random, KEM, JSSE `SSLContext`, and parameter-specification signatures. The BC pack covers selected fixed and parameterized digests, cipher engines and mode wrappers, MAC/signature, RSA key generation, and PBKDF2. Tested API versions are JDK 25 and bcprov-jdk18on 1.87. Exact signatures, supported names and parameter roles are encoded in rule definitions and metadata policies; unsupported calls remain available to extend coverage. Keep provider implementations distinct from requested algorithms: `AES` alone does not establish mode, padding, provider or effective key length. Documented names with explicit key size carry that property; unusual requested numeric sizes remain visible when within documented non-secret metadata bounds.

**Implemented Phase 9:** `crypto-rules-jsse` models selected SSLContext, SSLParameters, SSLEngine, SSLSocket and SSLServerSocket configuration and handshake calls. Configured protocol alternatives and suite/group/signature-scheme lists are distinct from runtime negotiation. `crypto-rules-bouncycastle` additionally provides `bouncycastle-pqc` for the public ML-KEM/ML-DSA/SLH-DSA BC 1.87 lightweight parameter specifications, generation and operations; JCA/JCE recognizes the provider's corresponding named algorithms and approved parameter-specification fields. `crypto-rules-tink` models selected named templates and predefined parameter objects plus keyset and primitive calls (tested 1.24.0). `crypto-rules-santuario` maps exact XML algorithm URIs, including XML signature/digest/encryption and key-wrap APIs (tested xmlsec 4.0.4). `crypto-rules-jose` contains separate `nimbus-jose` (10.11) and `jjwt` (0.13.0) packs for signing and encryption configuration and operations. JWE content encryption is the primary asset; the independent key-management choice is retained explicitly as a parameter. All packs register in the default knowledge base and advertise resolved dependency selectors where applicable. Client call sites and only rooted implementation paths produce findings. Equivalent procedures reuse shared canonical identities; dynamic objects, unrecognized names, arbitrary builder state and unsupported signatures remain uncertain or unclassified. Crypto libraries are test fixtures and scan inputs, not production implementation dependencies of rule modules.

To support these APIs the abstract domain propagates symbolic public static final reference-valued fields through local copies and bounded joins, without evaluating their object contents. Only exact documented field signatures allowed for a matched argument are emitted as `MetadataValue.Symbol`; joins with unknown values are unresolved. A separate bounded recognizer recovers a complete straight-line literal `String[]` immediately passed as the last API argument (maximum 16 elements); disclosure requires an explicit list policy and approval of every element. General heap/array propagation is not implied. No raw fields, key material, payloads or unapproved string values are disclosed. The evidence JSON contract increments to version 4 when a `SYMBOL` or `TEXT_LIST` appears, retaining all literal/field provenance and existing evidence statuses. The metadata policy, effects and loaded engine fingerprints invalidate stale cache evidence; tests verify new typed values survive a persistent-cache round trip. Only an explicitly curated final instance factory guaranteed to create a new object (SSLContext.createSSLEngine) is permitted to introduce a tracked instance-factory result. The protocol is not inferred as the engine's negotiated protocol.

**XML coverage extension:** The `crypto-rules-santuario` module additionally registers `santuario-stax` and `jdk-xml-dsig` in the default knowledge base (the JDK public API index already includes `javax.xml.crypto`). All three XML packs reuse exact, case-sensitive standard URI mappings. StAX configuration uses independent replacement slots for signature, digest, content encryption, key transport, key-transport digest, MGF and canonicalization. Symbolic additive actions are recorded independently rather than mistaken for a last-write-wins slot. Secure-part constructor/setter digest and transform evidence is linked to the explicit properties-call argument. Factories snapshot the supplied properties with their reaching configuration provenance; processing calls retain the stream direction and reaching engine creation, not a fabricated single algorithm or action. The JSR 105 pack normalizes the algorithm URI at the signature/digest factory, links explicit parameter-object evidence (e.g. HMAC output length), and models XMLSignature signing and validation. Abstract provider factories are opaque, so their results are not treated as guaranteed fresh object identities and algorithms from runtime XML remain unresolved. Canonicalization and transforms are metadata, not cryptographic assets. Document/reference identifiers, key material, XML contents and OAEP labels remain undisclosed. Tests cover exact public declarations, normalization, alternatives, redaction, provenance, runtime examples, schema validation and upload.

**JSR 105 operation correlation:** A rule can declare a configuration-producing return site with specific inputs. The analyzer propagates this provenance through aliases and bounded helper calls. Captured operands participate in escape invalidation. The ordered reference list is recovered from fixed-arity `List.of(...)` and joined position by position when list lengths agree. Normalization follows those positions back through `newReference` to the digest factories, and follows `newSignedInfo` back to the signature method. Each operation retains the source finding and its ordered intermediate links. The precomputed-digest overload is recorded explicitly. Digest values, URIs outside approved algorithm positions, and configuration originating in unmarshalled XML stay outside this flow analysis. These links use the evidence version 6 contract.

### Canonical registry and optional source enrichment

Use the CycloneDX registry ([`cryptography-defs.json`](https://github.com/CycloneDX/specification/blob/master/schema/cryptography-defs.json)) as a reference layer for algorithm-family vocabulary, variant naming patterns, primitive classifications and curve aliases. The initial versioned, offline `CanonicalAlgorithms` table is a curated subset aligned with the registry snapshot dated 2026-02-24 and supplemented by authoritative JCA names, API documentation and NIST OID registration. It is not a dynamic registry import: registry definitions do not describe JVM invocation signatures, API argument roles, provider behavior or application usage. A later pinned registry integration can validate/enrich canonical definitions and map them to the export schema independently of bytecode matching. Do not invent missing properties to fill a registry pattern.

An optional version-matched source-JAR input may enrich rule authoring and missing declaration parameter names, Javadoc descriptions, parameter units, documented defaults and line-level provenance. Use binary artifacts/signatures and actual trace edges as the authoritative usage evidence. Verify source artifact coordinates/version against the binary and label names/doc facts recovered from source separately from bytecode metadata; never infer caller-side inlined constants from target sources alone. Parsing or sourcing these artifacts is optional and not required for Phase 3 or offline scanning.

## 6. Internal inventory and uncertainty

Keep abstract analysis values separate from normalized findings. An illustrative Kotlin domain is:

```kotlin
sealed interface AbstractValue<out T> {
    data class Constant<T>(val value: T) : AbstractValue<T>
    data class Alternatives<T>(val values: Set<T>) : AbstractValue<T>
    data class Symbolic(val origin: String) : AbstractValue<Nothing>
    data object Unknown : AbstractValue<Nothing>
}
```

`Constant` denotes one proven value, `Alternatives` a bounded set of possible values, `Conditional` a set of approved configuration-derived candidates with an unknown runtime alternative, and `Unknown` insufficient information. Keep a reason for lost precision and make alternatives incomplete if analysis cannot rule out other values. Symbolic origins must be sanitized identifiers, never arbitrary expressions or raw secret data. Examples: `"AES"` → constant; `128 * 2` → 256; conditional `"SHA-1"`/`"SHA-256"` → alternatives; configured property 3072 → conditional 3072 if overrides are possible. Do not execute code to inspect possible argument values. A recognized factory with unknown algorithm is still a finding.

**Implemented configuration-resolution increment:** `ConfigurationInputs` enables a bounded scan-local resource and explicitly supplied system-property lookup. Derive only literal classpath resource names from supported class/classloader calls. Prove a fresh non-escaping local `Properties` allocation, empty construction and one successful `load(InputStream)` using a bounded forward control-flow pass; join only definite equal resource/object states. Mutation, escapes, ambiguous or exceptional loads, unknown streams and repeated allocations kill the proof. Parse bounded actual classpath resources with standard Java Properties semantics (including relative names and selected JAR entries), and use the explicit system-property map or a literal fallback for exact `System.getProperty` signatures. Never read ambient host properties, environment variables or arbitrary filesystem paths. Gradle resource-only directories are supplied separately from scanned class artifacts. The initial scope does not include dynamic loaders, arbitrary file/reader streams, properties-object summaries across methods, general field initialization or frameworks' configuration precedence.

Because the runtime can replace or override inputs, configuration dependence is an absorbing qualifier on inferred scalar candidates through local computations, merges, and bounded argument/return propagation. Materialize `ArgumentEvidence.Conditional` only after the existing metadata allowlist; unapproved values remain `NotDisclosed`. `ConfigurationRead` origins record safe symbolic key names, source kind and physical resource location, not resource contents; normalization maps conditional algorithm candidates to `Partial` with `CONFIGURATION_OVERRIDE_POSSIBLE`. Keep conditional key sizes conditional through receiver correlation. Evidence contract version 3 serializes these facts alongside the existing optional contextual evidence. Disable all resolution-dependent persistent cache records during configuration analysis, retaining declaration indexes; do not persist configuration values or hashes of individual values. The actual Maven and Gradle integration fixtures exercise resolution and overrides. Explicit build-tool configuration values are intended to be non-secret.

Normalize API representations to stable algorithm identity (e.g. JCA `SHA256`, `SHA-256`, Bouncy Castle `SHA256Digest`, and OID `2.16.840.1.101.3.4.2.1` normalize to SHA-256 when supported by the relevant API rule). Keep parameter distinctions that affect algorithm identity, but avoid fragmentation due to mere aliases. Model composite transformations explicitly (e.g. AES + GCM + NoPadding); never infer unspecified parameters or silently invent algorithm aliases.

The internal data model should include at least:

- `ArtifactIdentity`: PURL/coordinates when known, content hash, artifact origin, input kind and release selection.
- `CryptographicAsset`: canonical algorithm family and name, primitive, optional parameter set, key size, curve, mode, padding, OID, and crypto functions; parameter values retain uncertainty and derivation source. Extend asset types for protocols and other CycloneDX crypto asset types as necessary.
- `CryptoOccurrence`: artifact identity, class name, method name and descriptor, bytecode instruction index, optional source filename and line, called owner/name/descriptor, rule ID/version, detection confidence, classification, and resolved/unresolved parameter evidence. Associate factory/configuration/operation sites with the same asset where supported by object-flow evidence.
- `ScanResult`: input inventory, normalized distinct assets, asset-to-occurrence and artifact-to-asset relations, unresolved findings, scan configuration, versions, diagnostics and coverage status.

Phase 3 implements `CryptoAlgorithm`, `CryptoAsset`, `CryptoFinding`, `CryptoOccurrence` and `CryptoInventory` in `crypto-model`. Stable versioned IDs deduplicate normalized identities while retaining every distinct occurrence. The original `Invocation` and all inferred `InvocationArgument` provenance are stored unchanged; `NormalizedParameter` links a semantic role/unit back to the source argument. `AlgorithmEvidence` distinguishes known, alternatives, partial alternatives and unresolved reasons such as unknown, not disclosed, unsupported identifier, unlinked receiver or not applicable. Candidate asset links retain certainty separately from origin and dispatch evidence. The scanner normalizes its client occurrences and only trace edges linked to an actual client root, preserving all root occurrence IDs for shared implementation edges. Unclassified API calls and rule conflicts are retained separately. Internal key-type/key-generation identities and generic families are not assertions of complete procedures or literal CycloneDX primitive values. Confidence is documented evidence quality, not an arbitrary probability; do not merge confidence with algorithm certainty.

Distinguish these evidence categories internally:

| Category | Meaning |
|---|---|
| Provided | Included artifact contains a known implementation/capability (only assert with explicit rule evidence) |
| Referenced | Matching call site appears in analyzed bytecode |
| Reachable | Phase 10 optional declared-entrypoint contextual path suggests possible static reachability; not a runtime assertion |
| Observed | Optional runtime instrumentation actually witnessed a usage; later phase |

The presence of a crypto library and its internal capabilities does not prove application use. The initial usage inventory contains only client references and possible implementation paths rooted at those references, not all provided algorithms. Separately identified provided capabilities must never be merged into usage evidence automatically. Preserve the artifact that owns each site and distinguish boundary-rooted potential reachability from actual application-entrypoint reachability and runtime observations.

## 7. CycloneDX export

Implemented Phase 5: `cyclonedx-export` uses `cyclonedx-core-java` 13.1.0 (CycloneDX JSON 1.7 with its bundled 1.7.1 schema and referenced subschemas). The production module depends on `crypto-model`, not the scanner or upload adapter. `CycloneDxExporter.generate(CbomExportInput)` builds the library's BOM model, serializes it and validates it offline against `Version.VERSION_17`. `write` validates before atomically replacing the configured path; the default is `build/reports/cbom.json`. The scanner exposes `ScannedArtifact.provenance()` for adaptation to the model. If a consuming installation supports a different version, add an explicit compatibility profile rather than silently changing the contract.

The application is the BOM metadata component (merge an explicitly specified or unambiguous matching application artifact). All scanned artifact identities become software components with supplied PURL/coordinates and SHA-256 when available; class-directory aggregate hashes are labeled separately from file hashes. Add a JDK platform component when JDK image occurrences need an owning component. Content/coordinate-based `bom-ref` values and canonical algorithm IDs are stable; validate supplied PURL syntax and inventory/dependency ref consistency. A flat resolved classpath does not imply direct software edges: the request accepts explicit `SoftwareDependency` endpoints, and a native composition marks dependency completeness unknown.

Each known, alternative or partial candidate is represented by a deduplicated `cryptographic-asset` component. Map known algorithms/protocols to native `cryptoProperties`, including supported primitives, mode, padding, OID, explicit parameter sets and applicable functions. Consult the library's pinned registry enum for native algorithm-family and curve values; original canonical definitions survive even if the native field cannot represent them. Do not equate key types or key-generation requests with actual key material, treat every random generator as DRBG, infer provider security levels, or globally modify an algorithm asset based on one receiver's configuration. Functions and software-to-crypto `dependsOn` relationships use known referenced candidate evidence only. Alternative and partial links are evidence, not definitive dependencies. There are no `provides` edges until actual provided-capability evidence exists.

Native asset evidence occurrences carry globally unique refs per finding/asset pair, locations, caller symbols, debug lines when available, and JSON additional context identifying the original finding, artifact, instruction ordinal, origin and candidate certainty. The instruction ordinal is not a class-file offset. The full, versioned evidence contract uses ordinary `net.codesup.cbom:*` properties: artifact and canonical algorithm records, asset-level candidate certainties, a BOM property per finding or unclassified occurrence, rule-pack metadata and diagnostics. The JSON-valued records deliberately preserve `Known`, `Alternatives`, `Partial`, `Unresolved`, `NotDisclosed`, raw argument descriptors and approved evidence, names and provenance, receiver candidates and reaching slots, effective parameter links, rule versions, candidate assets and all root occurrence IDs. Unresolved, not-applicable and unclassified records are retained without invented asset components. The usage classification is `REFERENCED`, not runtime observed or application-entrypoint reachable; dependency classpath role `PROVIDED` is distinct from an algorithm-provides assertion.

All provenance and diagnostics are embedded in the local CBOM, so a separate diagnostics sidecar is not required in Phase 5. Component, relationship and evidence ordering is deterministic. Each generated document receives a fresh UUID serial by default. The exporter accepts an explicit UUID for reproducibility tests and an optional timestamp. Supplied local artifact locations are preserved intentionally, and references remain stable with known content identity. The exporter explicitly serializes only the public approved evidence model. Never export actual keys, passwords, tokens, payloads, IVs, raw key material, environment values or arbitrary string constants. Restrict parameter extraction and logs to intentionally allowlisted semantic metadata, including a safe representation of unresolved values. Unit and integration tests validate positive and deliberately invalid documents with the bundled schema, exercise actual compiled JVM fixtures, check unique/non-dangling references and preserve existing output after a failed export.

## 8. Mnemosyne integration is a separate build step

Implemented Phase 6: `cbomkit-client` contains the standalone `MnemosyneClient` using JDK HTTP client and pinned CycloneDX validation only; no production dependency on scanner, rule packs, model or exporter. It consumes an existing file, enforces a configurable size limit, snapshots and validates its UTF-8 JSON against the exact supported 1.6/1.7 schema, then sends those bytes unchanged. The supplied version-specific project identifier is encoded as one path segment, or a valid versioned application PURL is used from the BOM metadata. The server root may include a deployment mount prefix. The reference contract is [CBOMkit 2.3.0 OpenAPI](https://github.com/cbomkit/cbomkit/blob/2.3.0/openapi.yaml) and its [resource test](https://github.com/cbomkit/cbomkit/blob/2.3.0/src/test/java/com/ibm/presentation/api/v1/database/CBOMResourceTest.java): raw JSON `POST /api/v1/cbom/{projectIdentifier}`, acknowledged with HTTP 200. No assumed compatibility with other API profiles.

Authentication supports no credentials, bearer token, Basic credentials and one or more configurable header suppliers for deployments with an authentication gateway. The reference OpenAPI does not declare an upload security scheme. Credentials are supplied from caller configuration at runtime, never embedded in URLs, arguments, error messages or response-body logs. Enforce HTTPS for non-loopback unless explicitly opted out, retain platform TLS checks and never follow redirects. Connect/request timeouts and retry count/backoff are configurable. The reference [store implementation](https://github.com/cbomkit/cbomkit/blob/2.3.0/src/main/java/com/ibm/usecases/database/commands/StoreCBOMCommandHandler.java) replaces an existing record with a new UUID, so POST replay is not assumed idempotent. Default retries are limited to connection-establishment failures and HTTP 429; honor valid `Retry-After` within the bounded budget and stop if a server requires a longer wait. Possibly committed request timeouts, transport failures and selected transient 5xx/408 responses are retried only by explicit opt-in, retaining uncertainty across attempts. No retry on authentication/validation rejection, redirects, TLS failure or interruption. A receipt/failure reports attempts, status, snapshot size/digest on success and delivery uncertainty, never server response contents.

`:cbomkit-client:uploadCbom` is a separate explicitly invoked task (environment-based configuration, documented in README) with no dependency on scanning or generation. Configuration caching is disabled for the publication task. Generation's analysis/export do not perform network I/O, and upload failures leave the local artifact intact. The mock integration suite uses only ephemeral loopback HTTP servers with dummy credentials; exercises the actual Phase 5 exporter output, byte-for-byte transport, identifier encoding, authentication, retry boundaries, timeouts, interruption, diagnostics and no redirect credential forwarding. A dry-run verifies the upload task has no generation dependency. Phase 8 Gradle and Maven plugins expose the same separate operation; an optional future repository publication step may attach the CBOM with a `cbom` classifier. Central compliance checks are not part of scanning.

**Live compatibility:** The opt-in `:cbomkit-client:liveIntegrationTest` suite defaults to CBOMkit 2.4.0 on Cressida and can target the HTTPS VPS with `CBOMKIT_TARGET=vps` and environment-supplied Basic credentials. It checks repository and frontend availability and CORS, scans a compiled JCA and Bouncy Castle synthetic application, uploads its validated CycloneDX 1.7 CBOM and a separate 1.6 fixture, then retrieves and compares the entire stored `bom` tree for each document. Each run uploads fixtures under unique versioned identifiers retained for frontend inspection. Ordinary builds continue to use mock servers only. JSON equality verifies the storage of provenance and uncertainty in this deployment. Rendering custom evidence in the frontend requires a separate check. `local-cbomkit/compose.yaml` provides a separate loopback-only development deployment.

## 9. Incremental analysis and cache

Cache artifact-local results, not final application CBOMs, using a versioned content-addressed key comprising artifact SHA-256, scanner implementation version, ruleset version/content fingerprint, target Java release, abstract interpretation configuration and cache schema version. Include relevant resolution context whenever results depend on other artifacts, classpath ordering, entrypoints or interprocedural summaries. A local scan can be reused across projects only when its key captures all semantic dependencies.

Stage 3's in-memory summaries depend on raw abstract values and passed object state. Do not persist these summary keys, raw constants or hashes of undisclosed values. Phase 7 distinguishes context-independent artifact-local evidence from contextual results; a persistent contextual entry needs the effective classpath identity/order, participating artifact hashes, rule/effect fingerprints, contextual analysis configuration and approved evidence/provenance, together with completeness information. A change to a caller or resolved helper can invalidate contextual evidence even if the crypto API artifact itself is unchanged.

Persist normalized results and provenance or safe relocatable occurrence records; rebind artifact identities for the current scan. Store diagnostic/completeness metadata and never use partial results as equivalent to a successful complete scan. Use atomic writes, corruption detection and graceful cache miss fallback; treat cache contents as untrusted. Do not persist secrets or raw bytecode values. Provide explicit cache bypass/clear and hit/miss statistics. Keep caching optional so cached and uncached scans produce equivalent semantic inventories. A future organizational cache can reuse context-independent library analysis; it is not required for initial implementation.

**Implemented Phase 7:** `analysis-cache` owns the bounded, versioned typed record format, store and per-scan cache session. The scanner coordinates the following four layers:

| Record | Semantic scope |
|---|---|
| Artifact declaration index | Artifact kind and SHA-256, target release, class size limit, engine fingerprint; relative entries rebound to the current artifact |
| Client artifact evidence | Artifact plus full resolution fingerprint; approved invocations and, if enabled, bounded helper-call index |
| Implementation method evidence | Resolution fingerprint and reached method's physical binary location and signature; rooted graph rebuilt with current limits |
| Contextual evidence | Resolution fingerprint, current baseline roots, trace eligibility and helper-call index; approved contextual invocations and provenance only |

The resolution fingerprint includes the ordered effective classpath with hashes, paths, component identities and roles; selected targets; implementation boundary; trace and interprocedural limits; metadata and registered rule/effect fingerprints; target release and, when JDK crypto is selected, the running JDK image SHA-256. The engine identity includes the actual loaded scanner, analyzer and dependency binaries and runtime version. Only the declaration index is path-independent; resolution-dependent evidence is intentionally conservatively invalidated when any participating artifact or its path changes. The analyzer's opt-in identity is required for custom implementations. Normalization, receiver correlation and export always run afresh with current rule logic; no final CBOM is cached.

Entries are published only after a stable-input recheck and successful complete analysis of their record's scope. Missing or malformed resolution inputs disable dependent cache reuse; analysis failures, trace limits or incomplete call indexes prevent contextual publication. Legitimate `Unknown`, `Alternatives` and `NotDisclosed` values remain evidence, not cache failures. If observed classpath content changes during a cached scan, discard pending writes and repeat the scan in bypass mode with a diagnostic. Input stability during the scan remains the build adapter's responsibility.

The store has version/key/completeness/length/SHA-256 envelopes, strict typed JSON, size bounds and same-directory atomic publication. Validation includes safe relative class entries and current allowlist/resolution checks. No executable serialization or raw abstract values cross the persistence boundary. Missing, invalid and I/O-failed entries cause fresh analysis; counters remain operational metadata. Expose `READ_WRITE`, `READ_ONLY`, `REFRESH` and `BYPASS` modes through both scanner entry points and `clear()` through the cache store. Trust local cache writers (checksum is not authentication); shared or remote cache protocols, per-entry dependency minimization, eviction and cache migration are deferred. Tests cover persistent hits across scanner instances, all four layers, byte-identical exported CBOM, invalidation including changed helper bytecode, corruption fallback, mode/size limits, incomplete analysis, and absence of undisclosed fixture operands in stored entries.

## 10. Target module structure

The Gradle module structure establishes the scanner libraries, JCA/JCE, Bouncy Castle, JSSE, Tink, Santuario and JOSE rules, persistent cache, export and upload boundaries, test fixtures, and implemented Maven and Gradle integration projects. The original empty `app`/`utils` scaffold is no longer registered in the build. Extend rule coverage and implement the CLI independently when required.

```text
cbom-extract/
  analysis-api/            # Classpath, scan config, generic analysis contracts
  bytecode-analysis/       # ASM traversal, abstract interpretation, call resolution
  crypto-model/            # Assets, uncertainty, occurrences, provenance
  crypto-rules-api/        # Rule DSL/contracts and normalization interfaces
  crypto-rules-jca/        # JCA/JCE rules and normalization data
  crypto-rules-jsse/       # TLS rules
  crypto-rules-bouncycastle/
  crypto-rules-tink/
  crypto-rules-santuario/
  crypto-rules-jose/        # Nimbus and JJWT rule packs
  classpath-scanner/       # Artifact enumeration and scan orchestration
  analysis-cache/          # Persistent cache adapter
  cyclonedx-export/        # JSON/schema validation and evidence mapping
  cbomkit-client/          # Mnemosyne upload adapter only
  build-integration/      # Shared generation workflow for build-tool adapters
  test-fixtures/           # Compiled representative application/dependency samples
  cli/                     # Thin standalone entrypoint
  gradle-plugin/           # Runtime classpath selection and separate build tasks
  maven-plugin/            # Equivalent Maven integration
```

Dependency direction: `crypto-model` and `analysis-api` are foundational; the generic analyzer implements analysis interfaces and does not depend on specific rule packs, CycloneDX or Mnemosyne. Rule modules depend on the rule contracts and model; orchestration composes them. Export and cache consume analysis results; the uploader consumes the serialized CBOM. CLI and build integrations are thin composition roots. Test fixtures can be used across module tests without becoming production scan inputs.

### Build-tool integrations (implemented Phase 8)

`build-integration` accepts a `BuildGenerationRequest` with the resolved ordered `Classpath`, application coordinates, known direct edges between binary inputs, target selectors, implementation boundary/options, output and optional cache. It invokes dependency identification before any bytecode analysis, maps scanned artifacts and approved evidence into the existing exporter, and returns the output path and scan result. Only the adapters resolve build configurations; no Gradle/Maven API, source analysis, classloader-based discovery, or upload dependency is introduced into the scanner.

| Adapter | Generation | Explicit upload |
|---|---|---|
| Gradle plugin `net.codesup.cbom` | `generateCbom`: compiled main class directories, resolved main runtime configuration and selected component graph | `uploadCbom`: configured existing file or environment override, no generation dependency |
| Maven plugin `net.codesup.cbom:cbom-extract-maven-plugin` | `cbom:generate`: after compile; Mojo requires runtime dependency resolution, optional binding at `process-classes` | `cbom:upload`: no lifecycle phase or runtime dependency resolution |

For Gradle, depend on the main classes task and preserve the original runtime artifact order. Capture detached resolution metadata from `ResolvedArtifactResult` and the selected component graph (including project dependencies), not the Gradle/plug-in/test classpath. Generation is compatible with the configuration cache and uses the analysis cache rather than Gradle's output cache, leaving an existing CBOM intact until successful validation/replacement. For Maven, take `MavenProject.runtimeClasspathElements` and selected compile/runtime `Artifact` metadata, including classifiers, and preserve known edges from selected dependency trails and direct dependency declarations. POM-only modules are skipped and missing production output fails generation explicitly. Target Java release is derived from the main Java compiler configuration when available, overridable for both tools. Scanner JDK and target release remain distinct.

Application and known dependency coordinates provide canonical Maven PURLs, never filenames. Preserve anonymous file inputs and supply optional explicit `PROVIDED` paths as a distinct role; explicit additional API JAR paths and dependency selectors undergo the same boundary planning as other targets. Do not invent direct graph edges when component/artifact endpoints are ambiguous or absent, or treat a transitive closure as direct dependencies. The published graph remains marked partial. Tests verify direct/transitive edges, project dependency identity, test/provided scope exclusion, exact additional targets, unused implementation exclusion and identical cached evidence.

Each analyzed JVM module writes its own validated local CBOM. Both adapters default to a module-local persistent cache with configurable modes and use the same environment-only upload workflow; no credentials appear as task inputs or POM parameters. Neither plugin automatically uploads, compiles tests, nor attaches the CBOM to artifact publication. The actual plugin and shared library publications are available from the project-local Maven-format `build/repository` (including Gradle marker and versioned Maven descriptor). CLI integration tests load real plugin code using private offline fixture repositories and use loopback-only mock HTTP for the separate upload. Gradle TestKit covers configuration cache reuse and missing-runtime-dependency upload independence; Maven CLI covers runtime resolution and independent upload using the packaged JAR. Build-tool compatibility is tested with the pinned Gradle wrapper and Maven 3.10.2 running on Java 25; broader versions, Android/nonstandard JVM variants, multi-module aggregation and automatic CBOM attachment are not asserted.

The Maven checks also run the checked-in JCA/JCE and Bouncy Castle consumer example through its actual `process-classes` lifecycle in a private copied project. Verify schema conformance, canonical SHA-256 deduplication between JCA and lightweight Bouncy Castle, explicit AES/RSA and digest parameters, receiver-state correlation and context-specific digests. The bundled properties-file RSA size and explicitly supplied system-property SHA-3 width are conditional candidates with computation and configuration origins. Changing the resource and supplied map must update evidence despite declaration-index cache hits, and changing ambient scanning JVM properties must not affect evidence. Real lifecycle plugin JARs and the Bouncy Castle binary come from isolated Gradle fixture configurations; no Maven CLI network access or mutation of the checked-in example is required.

## 11. Implementation roadmap and acceptance gates

Implement in small, reviewable increments. Each phase must build and pass `./gradlew check`; add automated regression tests before moving on. Use Java and Kotlin compiled samples, local binary-only dependency JARs and synthetic fixtures with harmless dummy data. Do not rely on source files in the analyzer.

| Phase | Deliverable | Acceptance criteria |
|---|---|---|
| 1 | Dependency identification, client scanner and rooted implementation trace | Explicit production input includes application classes and direct/transitive dependency JARs; excludes tests; resolved coordinates identify search targets, non-crypto dependencies form search scope; target libraries do not seed discovery. Reached private helpers are traced, uncalled methods are absent, and root-linked binary-only findings have artifact/class/method/instruction provenance. No application code executes. Diagnostics expose skipped files and trace limits. |
| 2 | ASM constant resolution and names | Literal and computed digest/cipher parameters, integer/long arithmetic, conversions, locals, branch alternatives, string compositions and static-final fields are resolved when proven; unknown/mutable/dynamic values survive, loops terminate; formal parameter names and actual constant/local provenance are preserved where present; inlined semantic labels are explicitly separate; unapproved values are not disclosed. |
| 3 | Extensible JCA/JCE and Bouncy Castle knowledge base | Tested exact declarations and aliases normalize equivalent SHA-256 representations (including OID and BC concrete type) to one asset with distinct root-linked occurrences; algorithm variants and families remain distinct; parameter names and provenance survive semantic interpretation; unknown/partial alternatives and unclassified signatures are retained; additional packs extend recognition without scanner changes; provider defaults and receiver associations are not invented. |
| 4 | Intraprocedural receiver and data-flow analysis | Local copies, branches, simple arithmetic and RSA generator initialization are recovered; aliases correlate configuration with operations; distinct receivers do not cross-contaminate; dynamic inputs, alternatives, exceptions and loops terminate conservatively. |
| 5 | CycloneDX export | Local JSON validates against pinned schema; components, hashes, refs and evidence are linked; unresolved findings are represented; no secrets leak; repeated scans yield equivalent output. |
| 6 | Mnemosyne upload | Separate opt-in task consumes validated local JSON; mock tests verify request, encoding, failure handling and credential redaction; local CBOMkit integration tests verify complete round trips for 1.6 and scanner-generated 1.7 documents. |
| 7 | Persistent cache | Identical cached/uncached semantic result, hits for unchanged JARs, misses for changed artifact/rules/config/release/context; corrupted cache safely rescans. |
| 8 | Gradle and Maven integration | Runtime classpath and provenance obtained from build metadata; standalone scanner and JUnit fixture still work; generation and upload remain independently callable. |
| 9 | Additional rule packs | Implemented JSSE, BC PQC, Tink, Santuario, Nimbus and JJWT; verify announced rule declarations against the pinned API binaries, automatic dependency selection, client/implementation isolation, normalized aliases and parameter evidence, unknown and alternative values, redaction, persistent cache, and schema-valid CycloneDX 1.7 output with evidence version 4. |
| 10 | Advanced interprocedural analysis and optional runtime monitoring | Static increment implemented: allocation-driven dispatch with alternatives/opaque joins, bounded recursive summaries and proven branch pruning, optional exact client entrypoint contexts, provenance and uncertainty in evidence version 5; runtime agent evidence remains optional future work and would be distinctly Observed. |

### Minimum viable release definition

Phases 1–5 yield a usable local scanner. A fixture constructs the resolved production classpath with an application and at least one transitive runtime JAR without sources, produces schema-valid CycloneDX JSON, and demonstrates: SHA-256 recognition in client code and on a reached implementation path, exclusion of unused provider capabilities from usage findings, stable normalization with multiple occurrences, a known transformation and RSA key-size configuration, a conditional alternative and an unresolved configuration, separation of Provided and Referenced, no false assertion of runtime reachability, and absence of test-only components. Add phase 6 for the first end-to-end Mnemosyne workflow.

## 12. Explicit limitations and follow-up decisions

- Static bytecode is not a runtime trace. Dead code, reflection, dynamic proxies, service loaders, generated classes, `invokedynamic`, dynamic providers and classloading may conceal calls or make dispatch ambiguous. Record coverage gaps; do not promise exhaustive detection.
- Native/JNI code, external services, encrypted or runtime-generated bytecode, separate processes and arbitrary external configuration frameworks are outside scope. The opt-in classpath properties and explicit system-property increment describes configuration candidates, not an actual runtime snapshot. Non-JVM crypto is outside the scanner's scope.
- Runtime-dependent arguments, implicit provider defaults, key lengths inferred from external key material, complex heap state, mutable fields, cross-thread effects and unresolved call chains may remain unknown. Unknown does not mean safe or absent.
- API recognition is only as complete as the versioned knowledge base. Unsupported crypto APIs, wrappers and self-contained implementations may be missed; document supported signatures and versions. No universal detection of cryptography from arbitrary computation is claimed.
- Multi-release, shaded, nested or unusual deployment packaging needs explicit handling and coverage tests; duplicate classes cannot be treated as all simultaneously active. Server/JDK libraries require declared scope.
- Source filenames and line numbers may be unavailable from stripped class files. Artifact hash, class, method descriptor and instruction index remain the primary location.
- CBOM schema conformance does not guarantee that Mnemosyne/Coeus preserves every detail. Confirm interoperability and evidence rendering before production use. Keep the local report authoritative for full analysis diagnostics.
- The scanner inventories evidence for downstream assessment. It does not declare algorithms compliant, quantum-safe, exploitable, or actually used based solely on presence in a classpath.

Open decisions: supported target JDK range, pinned ASM and CycloneDX library versions, precise schema-compatible mapping for unresolved usages, Mnemosyne release/transport compatibility, rule DSL ergonomics, and performance budgets on representative production classpaths. Resolve and record these when implementing the corresponding phase; do not block the initial artifact and call-site inventory on later decisions.

## 13. Implementation references

- ASM project and API documentation: https://asm.ow2.io/
- Java Cryptography Architecture and standard algorithm names: https://docs.oracle.com/en/java/javase/
- CycloneDX specification and schemas: https://cyclonedx.org/specification/ and https://github.com/CycloneDX/specification
- CycloneDX Java library: https://github.com/CycloneDX/cyclonedx-core-java
- CBOMkit and deployed-version OpenAPI contract: https://github.com/cbomkit/cbomkit
- SootUp (future investigation): https://github.com/soot-oss/SootUp
- WALA (future investigation): https://github.com/wala/WALA

Treat the references as implementation inputs: verify the exact supported versions and documented API behavior when adding dependencies, rules or integration contracts.
