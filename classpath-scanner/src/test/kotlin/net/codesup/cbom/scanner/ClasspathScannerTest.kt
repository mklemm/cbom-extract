package net.codesup.cbom.scanner

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import net.codesup.cbom.analysis.*
import net.codesup.cbom.export.*
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.*
import org.cyclonedx.Version
import org.cyclonedx.parsers.JsonParser
import org.junit.jupiter.api.io.TempDir
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Handle
import org.objectweb.asm.Label
import org.objectweb.asm.Opcodes.*
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.UUID
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import kotlin.test.*

class ClasspathScannerTest {
    @Test
    fun `export rooted JVM inventory as schema-valid CycloneDX with uncertainty and provenance`(@TempDir temp: Path) {
        val scan = fullScan
        val inventory = scan.cryptoInventory
        val artifacts = scan.artifacts.map { it.provenance() }
        val bc = scan.artifacts.single { it.entry.path == bcJar }.provenance()
        val input = CbomExportInput(fixtureComponent, inventory, artifacts,
            dependencies = listOf(SoftwareDependency(SoftwareReference.Application, SoftwareReference.Artifact(bc))),
            diagnostics = scan.diagnostics.map { ExportDiagnostic(it.code.name, it.location, it.message) },
            serialNumber = UUID.randomUUID())
        val exporter = CycloneDxExporter()
        val json = Files.readString(exporter.write(input, temp.resolve("cbom.json")))
        val errors = JsonParser().validate(json, Version.VERSION_17)
        assertTrue(errors.isEmpty(), errors.joinToString { it.message.orEmpty() })
        val mapper = ObjectMapper()
        val doc = mapper.readTree(json)
        fun properties(node: JsonNode, name: String) = node.path("properties")
            .filter { it.path("name").asText() == name }.map { mapper.readTree(it.path("value").asText()) }
        val app = doc.at("/metadata/component")
        val components = doc.path("components").toList()
        val software = listOf(app) + components.filter { it.path("type").asText() != "cryptographic-asset" }
        val crypto = components.filter { it.path("type").asText() == "cryptographic-asset" }
        assertEquals(fixtureComponent.purl, app.path("purl").asText())
        assertEquals("application", app.path("type").asText())
        assertEquals(sha256(fixtureJar), app.at("/hashes/0/content").asText())
        assertEquals(inventory.assets.size, crypto.size)
        assertEquals(inventory.assets.map { it.id }.toSet(), crypto.map { it.path("bom-ref").asText() }.toSet())
        assertTrue(software.none { it.path("name").asText().contains("junit", ignoreCase = true) })
        val artifactRecords = software.flatMap { properties(it, CbomProperties.ARTIFACT) }
        assertTrue(artifacts.all { artifact -> artifactRecords.any { it.path("sha256").asText() == artifact.sha256 } })
        assertTrue(artifactRecords.any { it.path("kind").asText() == "JDK_IMAGE" })

        fun asset(algorithm: CryptoAlgorithm) = crypto.single { it.path("bom-ref").asText() == algorithm.id }
        val sha256 = asset(CanonicalAlgorithms.hash("SHA-256"))
        assertEquals("hash", sha256.at("/cryptoProperties/algorithmProperties/primitive").asText())
        assertEquals("SHA-2", sha256.at("/cryptoProperties/algorithmProperties/algorithmFamily").asText())
        assertEquals("2.16.840.1.101.3.4.2.1", sha256.at("/cryptoProperties/oid").asText())
        assertTrue(sha256.at("/evidence/occurrences").size() >= 5)
        val gcm = crypto.single { it.path("name").asText() == "AES-GCM" }
        val gcmProperties = gcm.at("/cryptoProperties/algorithmProperties")
        assertEquals("ae", gcmProperties.path("primitive").asText())
        assertEquals("gcm", gcmProperties.path("mode").asText())
        assertEquals("raw", gcmProperties.path("padding").asText())
        assertTrue(gcmProperties.path("cryptoFunctions").any { it.asText() == "encrypt" })
        val fixedSize = crypto.single { it.path("name").asText() == "AES-128-GCM" }
        assertEquals("128", fixedSize.at("/cryptoProperties/algorithmProperties/parameterSetIdentifier").asText())
        val tls = crypto.single { it.path("name").asText() == "TLS 1.3" }
        assertEquals("protocol", tls.at("/cryptoProperties/assetType").asText())
        assertEquals("tls", tls.at("/cryptoProperties/protocolProperties/type").asText())
        assertEquals("1.3", tls.at("/cryptoProperties/protocolProperties/version").asText())

        val findings = properties(doc, CbomProperties.FINDING).associateBy { it.path("id").asText() }
        val unclassified = properties(doc, CbomProperties.UNCLASSIFIED)
        assertEquals(inventory.findings.map { it.id }.toSet(), findings.keys)
        assertEquals(inventory.unclassified.map { it.occurrence.id }.toSet(), unclassified.map { it.at("/occurrence/id").asText() }.toSet())
        assertEquals(input.diagnostics.distinct().size, properties(doc, CbomProperties.DIAGNOSTIC).size)
        val operation = receiverFindings("distinctAndReconfigured").first { it.role == ProcedureRole.OPERATION }
        val exported = findings.getValue(operation.id)
        val size = exported.at("/correlation/effectiveParameters").single { it.at("/parameter/role").asText() == "keySize" }
        assertEquals(3072, size.at("/parameter/evidence/value/value").asInt())
        val config = findings.getValue(size.path("sourceFindingId").asText())
        assertEquals("CONFIGURATION", config.path("role").asText())
        assertEquals("keysize", size.at("/parameter/sourceArgument/parameterName/name").asText())
        assertTrue(size.at("/parameter/sourceArgument/origins").size() > 0)
        val factory = exported.at("/algorithmSource/factoryFindingIds").single().asText()
        assertEquals("FACTORY", findings.getValue(factory).path("role").asText())
        val gcmOperation = receiverFindings("parameterObject").single { it.role == ProcedureRole.OPERATION }
        val tag = findings.getValue(gcmOperation.id).at("/correlation/effectiveParameters")
            .single { it.at("/parameter/role").asText() == "tagSize" }
        assertEquals(128, tag.at("/parameter/evidence/value/value").asInt())
        assertEquals("PARAMETER_SPECIFICATION", findings.getValue(tag.path("sourceFindingId").asText()).path("role").asText())
        assertEquals("CONFIGURATION", findings.getValue(tag.path("viaFindingIds").single().asText()).path("role").asText())
        val rsaAsset = asset(CanonicalAlgorithms.keyGeneration("RSA"))
        assertTrue(rsaAsset.at("/cryptoProperties/algorithmProperties/cryptoFunctions").any { it.asText() == "keygen" })
        assertFalse(rsaAsset.at("/cryptoProperties/algorithmProperties").has("primitive"))
        assertFalse(rsaAsset.at("/cryptoProperties/algorithmProperties").has("parameterSetIdentifier"))

        val alternatives = receiverFindings("receiverAlternatives").single { it.role == ProcedureRole.OPERATION }
        assertEquals("ALTERNATIVES", findings.getValue(alternatives.id).at("/algorithm/status").asText())
        assertTrue(findings.getValue(alternatives.id).path("candidateAssets").all { it.path("certainty").asText() == "ALTERNATIVE" })
        val partial = receiverFindings("externalAlternative").single { it.role == ProcedureRole.OPERATION }
        assertEquals("UNCERTAIN_RECEIVER_STATE", findings.getValue(partial.id).at("/algorithm/reason").asText())
        val unresolved = receiverFindings("externalOnly").single()
        assertEquals("UNRESOLVED", findings.getValue(unresolved.id).at("/algorithm/status").asText())
        assertEquals(0, findings.getValue(unresolved.id).path("candidateAssets").size())
        val optional = receiverFindings("maybeConfigured").single { it.role == ProcedureRole.OPERATION }
        assertTrue(findings.getValue(optional.id).at("/correlation/receiver/candidates/0/configuration/initialization/mayBeAbsent").asBoolean())
        val records = findings.values + unclassified
        val roots = records.filter { it.at("/occurrence/origin").asText() == "CLIENT_REFERENCE" }
            .map { it.at("/occurrence/id").asText() }.toSet()
        val traced = records.filter { it.at("/occurrence/origin").asText() == "REACHED_IMPLEMENTATION" }
        assertTrue(traced.isNotEmpty())
        assertTrue(traced.all { it.at("/occurrence/clientEntryPointIds").size() > 0 &&
            it.at("/occurrence/clientEntryPointIds").all { root -> root.asText() in roots } })
        assertTrue(records.none { it.at("/occurrence/invocation/caller/name").asText() in setOf("unusedCrypto", "unused", "callInternal") })
        assertFalse(json.contains("NOT_A_REAL_SECRET"))
        assertFalse(json.contains("UNAPPROVED_FIXTURE_VALUE"))

        // Native components, evidence occurrences, and dependency endpoints have valid unique references.
        val componentRefs = (listOf(app) + components).map { it.path("bom-ref").asText() }
        val occurrences = crypto.flatMap { it.at("/evidence/occurrences").toList() }
        val allRefs = componentRefs + occurrences.map { it.path("bom-ref").asText() }
        assertEquals(allRefs.size, allRefs.distinct().size)
        assertTrue(records.all { it.at("/occurrence/artifactRef").asText() in componentRefs })
        assertTrue(occurrences.all {
            val context = mapper.readTree(it.path("additionalContext").asText())
            !it.has("offset") && context.path("findingId").asText() in findings &&
                context.path("artifactRef").asText() in componentRefs
        })
        val graph = doc.path("dependencies").toList()
        assertTrue(graph.all { it.path("ref").asText() in componentRefs &&
            it.path("dependsOn").all { ref -> ref.asText() in componentRefs } && !it.has("provides") })
        val softwareRefs = software.map { it.path("bom-ref").asText() }.toSet()
        val bcRef = artifactRecords.single { it.path("sha256").asText() == bc.sha256 }.path("bomRef").asText()
        assertEquals(setOf(bcRef), graph.single { it.path("ref").asText() == app.path("bom-ref").asText() }
            .path("dependsOn").map { it.asText() }.filter { it in softwareRefs }.toSet())

        // Ordering of an equivalent input does not affect the resulting bytes.
        val reordered = input.copy(artifacts = artifacts.reversed(), diagnostics = input.diagnostics.reversed(),
            inventory = inventory.copy(assets = inventory.assets.reversed().map { it.copy(evidence = it.evidence.reversed()) },
                findings = inventory.findings.reversed(), unclassified = inventory.unclassified.reversed(),
                rulePacks = inventory.rulePacks.reversed()))
        assertEquals(json, exporter.generate(reordered))
        val rescanned = scanFullFixture()
        assertEquals(json, exporter.generate(input.copy(inventory = rescanned.cryptoInventory,
            artifacts = rescanned.artifacts.map { it.provenance() },
            diagnostics = rescanned.diagnostics.map { ExportDiagnostic(it.code.name, it.location, it.message) })))
    }

    @Test
    fun `list calls to JDK Bouncy Castle and selected additional APIs from resolved runtime classpath`() {
        val result = fullScan
        val rows = result.occurrences.filter { it.artifact.entry.component == fixtureComponent }
        println("Indexed ${result.artifacts.size} runtime artifacts; found ${result.occurrences.size} client-to-API call sites.")
        println("Traced ${result.implementationTrace.methods.size} implementation declarations and ${result.implementationTrace.edges.size} edges.")
        println("Normalized ${result.cryptoInventory.findings.size} rule-matched call sites into ${result.cryptoInventory.assets.size} distinct candidate assets; " +
            "${result.cryptoInventory.unclassified.size} call sites remain unclassified.")
        println("Fixture calls (argument values limited to approved non-secret metadata):")
        rows.forEach { occurrence ->
            val call = occurrence.invocation
            println("${occurrence.artifact.entry.path.fileName}!/${occurrence.classEntry}" +
                "#${call.caller.name}:${call.sourceLine ?: "?"} [${call.instructionIndex}] -> ${call.invoked} " +
                call.arguments.joinToString(prefix = "(", postfix = ")") { arg ->
                    val originNames = arg.origins.mapNotNull { origin -> when (origin) {
                        is ArgumentOrigin.Field -> "${origin.signature.owner}.${origin.signature.name}"
                        is ArgumentOrigin.LocalVariable -> origin.name
                        is ArgumentOrigin.CallerParameter -> origin.name?.name
                        else -> null
                    } }.distinct()
                    "${arg.parameterName?.name ?: "arg${arg.index}"}:${arg.descriptor}=${arg.evidence}" +
                        (if (arg.semanticLabels.isNotEmpty()) " ${arg.semanticLabels.values}" else "") +
                        (if (originNames.isNotEmpty()) " from ${originNames.joinToString("/")}" else "")
                } +
                " [${call.match.targets.joinToString()}]")
        }

        assertEquals(runtimePaths.size + 1, result.artifacts.size)
        assertTrue(result.artifacts.all { it.sha256.matches(Regex("[0-9a-f]{64}")) })
        assertTrue(result.artifacts.none { it.entry.path.fileName.toString().contains("junit", ignoreCase = true) })
        assertEquals(sha256(fixtureJar), result.artifacts.single { it.entry.path == fixtureJar }.sha256)
        assertTrue(result.diagnostics.none { it.code in setOf(DiagnosticCode.CLASS_PARSE_FAILED, DiagnosticCode.CLASS_READ_FAILED,
            DiagnosticCode.ARTIFACT_READ_FAILED, DiagnosticCode.JDK_TARGET_UNAVAILABLE, DiagnosticCode.TARGET_NOT_FOUND) },
            result.diagnostics.joinToString("\n"))

        val digest = find(rows, "directCalls", "java/security/MessageDigest", "getInstance")
        assertEquals(known("SHA-256"), digest.arguments.single().evidence)
        assertEquals("(Ljava/lang/String;)Ljava/security/MessageDigest;", digest.invoked.descriptor)
        assertEquals(setOf("jdk-crypto"), digest.match.targets)
        assertTrue(digest.instructionIndex >= 0)
        assertEquals("JavaCryptoFixture.java", digest.sourceFile)
        assertNotNull(digest.sourceLine)
        assertEquals("algorithm", digest.arguments.single().parameterName?.name)
        val cipher = find(rows, "directCalls", "javax/crypto/Cipher", "getInstance")
        assertEquals(listOf(known("AES/GCM/NoPadding"), known("BC")), cipher.arguments.map { it.evidence })
        assertEquals(known(3072), find(rows, "directCalls", "java/security/KeyPairGenerator", "initialize").arguments.single().evidence)
        val key = find(rows, "directCalls", "javax/crypto/spec/SecretKeySpec", "<init>")
        assertEquals(ArgumentEvidence.Unknown, key.arguments[0].evidence)
        assertEquals(known("AES"), key.arguments[1].evidence)

        val bc = find(rows, "directCalls", "org/bouncycastle/crypto/digests/SHA256Digest", "<init>")
        assertEquals(setOf("jar:$bcJar"), bc.match.targets)
        assertEquals(InvocationKind.SPECIAL, bc.kind)
        val bcUpdate = find(rows, "directCalls", "org/bouncycastle/crypto/digests/SHA256Digest", "update")
        assertEquals(listOf("[B", "I", "I"), bcUpdate.arguments.map { it.descriptor })
        assertEquals(known(256), find(rows, "directCalls", "org/bouncycastle/crypto/KeyGenerationParameters", "<init>").arguments[1].evidence)
        assertEquals(known("SHA-384"), find(rows, "calculateDigest", "java/security/MessageDigest", "getInstance").arguments.single().evidence)
        assertEquals(known("HmacSHA256"), find(rows, "macFactory", "javax/crypto/Mac", "getInstance").arguments.single().evidence)

        // Target artifacts provide declarations, not independent occurrence roots.
        assertTrue(result.occurrences.none { it.artifact.entry.path in setOf(bcJar, extensionJar) })
        assertTrue(result.boundary.filter { it.artifact.entry.path in setOf(bcJar, extensionJar) }.all { it.clientClasses == 0 })
        assertTrue(result.implementationTrace.methods.any { it.method.artifact?.entry?.path == bcJar &&
            it.method.signature.owner == "org/bouncycastle/crypto/digests/SHA256Digest" && it.status == TraceMethodStatus.SCANNED })
        assertTrue(result.implementationTrace.methods.any { it.method.jdkRuntimeVersion != null &&
            it.method.signature.owner == "java/security/MessageDigest" && it.status == TraceMethodStatus.SCANNED })
        assertEquals(result.occurrences.size, result.implementationTrace.entryPoints.size)
        assertTrue(rows.none { it.shadowed })
    }

    @Test
    fun `preserve uncertainty and never expose arbitrary literal values`() {
        val args = fullScan.occurrences.map { it.invocation }
            .filter { it.caller.name == "branchCalls" && it.invoked.owner == "java/security/MessageDigest" }
            .sortedBy { it.instructionIndex }.map { it.arguments.single().evidence }
        assertEquals(listOf(known("SHA-384"),
            ArgumentEvidence.Alternatives(setOf(MetadataValue.Text("SHA-1"), MetadataValue.Text("SHA-256"))),
            ArgumentEvidence.Unknown, ArgumentEvidence.Unknown, ArgumentEvidence.NotDisclosed), args)
        assertFalse(fullScan.occurrences.filter { it.artifact.entry.component == fixtureComponent }
            .toString().contains("NOT_A_REAL_SECRET_DO_NOT_EXPORT"))
    }

    @Test
    fun `extend API targets by resolved coordinates and match exact public signatures only`() {
        val calls = fullScan.occurrences.map { it.invocation }
            .filter { it.invoked.owner.startsWith("net/codesup/cbom/fixture/extension/") }
        assertEquals(3, calls.size)
        assertTrue(calls.all { it.match.targets == setOf("dependency:example:fixture-extension:1") })
        val abstractDeclaration = fullScan.implementationTrace.methods.single { it.method.signature.name == "interfaceMethod" }
        assertEquals(TraceMethodStatus.NO_BYTECODE, abstractDeclaration.status)
        val overloads = calls.sortedBy { it.instructionIndex }
        val tripleArgs = overloads.filter { it.invoked.descriptor == "(Ljava/lang/String;IJ)V" }
        assertEquals(2, tripleArgs.size)
        assertEquals(listOf(known("MODE_A"), known(17), ArgumentEvidence.Unknown), tripleArgs.first().arguments.map { it.evidence })
        assertEquals(listOf("mode", "flag", "value"), tripleArgs.first().arguments.map { it.parameterName?.name })
        assertTrue(tripleArgs.first().arguments.all { it.parameterName?.source == ParameterNameSource.METHOD_PARAMETERS })
        assertEquals(listOf(ArgumentEvidence.NotDisclosed, ArgumentEvidence.NotDisclosed, ArgumentEvidence.Unknown),
            tripleArgs.last().arguments.map { it.evidence })
        assertEquals(ArgumentEvidence.NotDisclosed,
            calls.single { it.invoked.descriptor == "(Ljava/lang/String;)V" }.arguments.single().evidence)
        assertTrue(fullScan.occurrences.none { it.invocation.invoked.owner.endsWith("\$Unrelated") })
        assertTrue(fullScan.occurrences.none { it.invocation.invoked.name in setOf("hidden", "internalCall", "nestedCall") })
        assertFalse(calls.toString().contains("UNAPPROVED_FIXTURE_VALUE"))
    }

    @Test
    fun `resolve inherited methods from selected public APIs without claiming virtual dispatch`() {
        val calls = fullScan.occurrences.map { it.invocation }.filter { it.caller.name == "inheritedApi" }
        assertEquals(2, calls.size)
        val virtual = calls.single { it.invoked.name == "publicMethod" }
        assertTrue(virtual.invoked.owner.endsWith("\$ExtendedApi"))
        assertTrue(virtual.match.declaration.owner.endsWith("/PublicBase"))
        assertEquals(InvocationKind.VIRTUAL, virtual.kind)
        val interfaceCall = calls.single { it.invoked.name == "interfaceMethod" }
        assertTrue(interfaceCall.invoked.owner.endsWith("\$ExtendedContract"))
        assertTrue(interfaceCall.match.declaration.owner.endsWith("/PublicContract"))
        assertEquals(InvocationKind.INTERFACE, interfaceCall.kind)
        assertTrue(calls.all { it.match.targets == setOf("dependency:example:fixture-extension:1") })
    }

    @Test
    fun `an additional JAR can be selected by exact path or basename and omitted otherwise`() {
        val classpath = Classpath.of(listOf(fixtureJar, extensionJar))
        val scanner = ClasspathScanner()
        assertTrue(scanner.scan(classpath, emptyList()).occurrences.isEmpty())
        val byPath = scanner.scan(classpath, listOf(ApiTarget.Jar(extensionJar)))
        val byName = scanner.scan(classpath, listOf(ApiTarget.JarNamed(extensionJar.fileName.toString())))
        assertEquals(5, byPath.occurrences.size)
        assertEquals(byPath.occurrences.map { it.invocation.invoked }, byName.occurrences.map { it.invocation.invoked })
        assertTrue(byPath.occurrences.flatMap { it.invocation.arguments }.none { it.evidence is ArgumentEvidence.Known })
        val missing = scanner.scan(classpath, listOf(ApiTarget.JarNamed("not-present.jar")))
        assertTrue(missing.occurrences.isEmpty())
        assertTrue(missing.diagnostics.any { it.code == DiagnosticCode.TARGET_NOT_FOUND })
    }

    @Test
    fun `ambiguous dependency and jar names are reported rather than silently selected`(@TempDir temp: Path) {
        val duplicate = temp.resolve(extensionJar.fileName)
        Files.copy(extensionJar, duplicate)
        val classpath = Classpath(listOf(ClasspathEntry(fixtureJar), ClasspathEntry(extensionJar, extensionComponent),
            ClasspathEntry(duplicate, extensionComponent.copy(version = "2"))))
        val scanner = ClasspathScanner()
        val result = scanner.scan(classpath, listOf(ApiTarget.JarNamed(extensionJar.fileName.toString()),
            ApiTarget.Dependency("example", "fixture-extension")))
        assertEquals(2, result.diagnostics.count { it.code == DiagnosticCode.AMBIGUOUS_TARGET })
        assertTrue(result.occurrences.isEmpty())
        val exact = scanner.scan(classpath, listOf(ApiTarget.Dependency("example", "fixture-extension", "1")))
        assertEquals(5, exact.occurrences.size)
    }

    @Test
    fun `scan directories with malformed classes and label duplicate class provenance`(@TempDir temp: Path) {
        val directories = listOf(temp.resolve("first"), temp.resolve("second"))
        for (root in directories) {
            val classFile = root.resolve(javaClassEntry)
            Files.createDirectories(classFile.parent)
            Files.write(classFile, fixtureClassBytes())
            Files.write(root.resolve("broken.class"), byteArrayOf(1, 2, 3))
        }
        val result = ClasspathScanner().scan(Classpath.of(directories + temp.resolve("missing.jar")), listOf(ApiTarget.JdkCrypto))
        assertEquals(2, result.artifacts.size)
        assertEquals(result.artifacts[0].sha256, result.artifacts[1].sha256)
        assertTrue(result.artifacts.all { it.kind == ArtifactKind.CLASS_DIRECTORY })
        assertTrue(result.occurrences.any { !it.shadowed && it.artifact.entry.path == directories[0] })
        // Shadowed bytecode is inventoried and diagnosed, but cannot seed a trace.
        assertTrue(result.occurrences.none { it.artifact.entry.path == directories[1] })
        assertTrue(result.diagnostics.any { it.code == DiagnosticCode.SHADOWED_CLASS })
        assertEquals(2, result.diagnostics.count { it.code == DiagnosticCode.CLASS_PARSE_FAILED })
        assertTrue(result.diagnostics.any { it.code == DiagnosticCode.UNSUPPORTED_ENTRY })
    }

    @Test
    fun `select the correct multi-release class and accept older class file formats`(@TempDir temp: Path) {
        val bytes = fixtureClassBytes()
        // Java fixture was genuinely compiled with --release 8 (major version 52).
        assertEquals(52, (bytes[6].toInt() and 0xff) * 256 + (bytes[7].toInt() and 0xff))
        val jar = temp.resolve("multi-release.jar")
        val manifest = Manifest().apply {
            mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
            mainAttributes.putValue("Multi-Release", "true")
        }
        JarOutputStream(Files.newOutputStream(jar), manifest).use { output ->
            for (name in listOf(javaClassEntry, "META-INF/versions/11/$javaClassEntry")) {
                output.putNextEntry(JarEntry(name))
                output.write(bytes)
                output.closeEntry()
            }
        }
        val scanner = ClasspathScanner()
        fun scan(release: Int) = scanner.scan(Classpath.of(listOf(jar), release), listOf(ApiTarget.JdkCrypto))
        val java8 = scan(8)
        val java11 = scan(11)
        assertTrue(java8.occurrences.isNotEmpty())
        assertEquals(java8.occurrences.size, java11.occurrences.size)
        assertTrue(java8.occurrences.all { it.classEntry == javaClassEntry })
        assertTrue(java11.occurrences.all { it.classEntry == "META-INF/versions/11/$javaClassEntry" })
        assertFalse(java11.diagnostics.any { it.code == DiagnosticCode.SHADOWED_CLASS })
        assertTrue(java8.diagnostics.any { it.code == DiagnosticCode.JDK_RELEASE_MISMATCH })
    }

    @Test
    fun `identify cryptography libraries from resolved build metadata before scanning any bytecode`() {
        val plan = fullPlan
        assertEquals(setOf(bcJar, extensionJar), plan.identifiedLibraries.map { it.path }.toSet())
        assertEquals("org.bouncycastle", plan.identifiedLibraries.single { it.path == bcJar }.component?.group)
        assertTrue(plan.boundary.implementationArtifacts.containsAll(listOf(bcJar, extensionJar)))
        assertEquals(runtimePaths.filter { it != bcJar }, plan.searchScope.entries.map { it.path })
        assertTrue(plan.searchTargets.contains(ApiTarget.JdkCrypto))
        // Identification needs only the supplied component metadata: a nonexistent file can be classified.
        val fake = Path.of("unresolved-file-for-identification.jar")
        val identified = CryptoLibraryIdentification.identify(Classpath(listOf(ClasspathEntry(fake,
            ComponentIdentity("org.bouncycastle", "bcprov-jdk18on", "1.87")))))
        assertEquals(fake, identified.identifiedLibraries.single().path)
        assertTrue(identified.searchTargets.contains(ApiTarget.Jar(fake)))
    }

    @Test
    fun `trace only client reached implementation bodies including private helpers and cycles`() {
        val trace = fullScan.implementationTrace
        val extensionMethods = trace.methods.filter { it.method.artifact?.entry?.path == extensionJar }
        val names = extensionMethods.map { it.method.signature.name }.toSet()
        assertTrue(setOf("configure", "helper", "reachedCrypto", "cycleA", "cycleB").all { it in names })
        assertTrue(names.none { it in setOf("unusedCrypto", "callInternal", "hidden", "nestedCall", "internalCall") })
        assertTrue(extensionMethods.none { it.status == TraceMethodStatus.METHOD_LIMIT || it.status == TraceMethodStatus.DEPTH_LIMIT })
        assertEquals(trace.methods.size, trace.methods.map { it.method }.toSet().size)
        val helperEdge = trace.edges.single { it.caller.signature.name == "helper" && it.invocation.invoked.name == "reachedCrypto" }
        assertEquals(TraceDispatch.DIRECT_DECLARATION, helperEdge.destination.dispatch)
        assertTrue(helperEdge.invocation.match.targets.isEmpty()) // private/package helper transition, not public API evidence
        val digestEdge = trace.publicApiCalls.single { it.caller.signature.name == "reachedCrypto" }
        assertEquals(known("SHA-224"), digestEdge.invocation.arguments.single().evidence)
        assertTrue(trace.edges.any { it.caller.signature.name == "cycleA" && it.destination.method?.signature?.name == "cycleB" })
        assertTrue(trace.edges.any { it.caller.signature.name == "cycleB" && it.destination.method?.signature?.name == "cycleA" })
        val roots = trace.entryPoints.filter { it.occurrence.invocation.invoked.name == "configure" }
        assertEquals(3, roots.size)
        assertTrue(roots.all { it.destination.method?.signature?.name == "configure" && it.destination.dispatch == TraceDispatch.DIRECT_DECLARATION })
        assertTrue(roots.all { root -> trace.publicApiCallsFrom(root).any { it == digestEdge } })
        val unrelatedRoot = trace.entryPoints.single { it.occurrence.invocation.invoked.name == "publicMethod" }
        assertTrue(trace.publicApiCallsFrom(unrelatedRoot).isEmpty())
    }

    @Test
    fun `configure a package boundary inside a mixed artifact`() {
        val result = fullScan
        val app = result.boundary.single { it.artifact.entry.path == fixtureJar }
        assertTrue(app.clientClasses > 0)
        assertTrue(app.implementationClasses > 0)
        assertTrue(result.occurrences.none { it.invocation.caller.owner.endsWith("/SupportHelper") })
        val helper = result.implementationTrace.methods.filter { it.method.signature.owner.endsWith("/SupportHelper") }
        assertEquals(listOf("used"), helper.map { it.method.signature.name })
        val use = result.implementationTrace.publicApiCalls.single { it.caller.signature.owner.endsWith("/SupportHelper") }
        assertEquals(known("SHA3-256"), use.invocation.arguments.single().evidence)
    }

    @Test
    fun `implementation-only classpath has no usage roots and trace limits are explicit`() {
        val scanner = ClasspathScanner()
        val targets = listOf(ApiTarget.Jar(extensionJar), ApiTarget.JdkCrypto)
        val noClients = scanner.scan(Classpath.of(listOf(extensionJar)), targets)
        assertTrue(noClients.occurrences.isEmpty())
        assertTrue(noClients.implementationTrace.methods.isEmpty())
        assertTrue(noClients.implementationTrace.publicApiCalls.isEmpty())
        val shallow = scanner.scan(Classpath.of(listOf(fixtureJar, extensionJar)), listOf(ApiTarget.Jar(extensionJar)),
            analysisBoundary = AnalysisBoundary(trace = ImplementationTraceOptions(maxDepth = 0)))
        assertTrue(shallow.implementationTrace.methods.any { it.method.signature.name == "helper" && it.status == TraceMethodStatus.DEPTH_LIMIT })
        assertTrue(shallow.diagnostics.any { it.code == DiagnosticCode.TRACE_LIMIT_REACHED })
        val limited = scanner.scan(Classpath.of(listOf(fixtureJar, extensionJar)), listOf(ApiTarget.Jar(extensionJar)),
            analysisBoundary = AnalysisBoundary(trace = ImplementationTraceOptions(maxMethods = 1)))
        assertTrue(limited.implementationTrace.methods.any { it.status == TraceMethodStatus.METHOD_LIMIT })
    }

    @Test
    fun `explicit fallback can identify a target jar without component metadata`() {
        val result = ClasspathScanner().scan(Classpath.of(listOf(fixtureJar, bcJar)), listOf(ApiTarget.BouncyCastle))
        assertTrue(result.occurrences.any { it.invocation.match.targets == setOf("bouncy-castle") })
        assertTrue(result.occurrences.none { it.artifact.entry.path == bcJar })
        val implementation = result.boundary.single { it.artifact.entry.path == bcJar }
        assertEquals(0, implementation.clientClasses)
        assertTrue(implementation.implementationClasses > 0)
        assertTrue(result.implementationTrace.methods.any { it.method.artifact?.entry?.path == bcJar })
    }

    @Test
    fun `propagate arithmetic conversions increments array lengths and Kotlin locals`() {
        val rows = fullScan.occurrences
        fun argument(method: String, owner: String = "javax/crypto/KeyGenerator", name: String = "init") =
            find(rows, method, owner, name).arguments.single()
        val arithmetic = argument("arithmeticSize")
        assertEquals(known(256), arithmetic.evidence)
        assertTrue(arithmetic.origins.filterIsInstance<ArgumentOrigin.LocalVariable>().any { it.name == "bytes" })
        assertTrue(arithmetic.origins.filterIsInstance<ArgumentOrigin.LocalVariable>().any { it.name == "keySize" })
        assertTrue(arithmetic.origins.filterIsInstance<ArgumentOrigin.Computation>().any { it.operation == "multiplication" })
        assertEquals(known(3072), argument("longSize", "java/security/KeyPairGenerator", "initialize").evidence)
        assertEquals(known(256), argument("incrementSize").evidence)
        assertEquals(known(256), argument("arrayLengthSize").evidence)
        val kotlin = argument("computedKotlinSize")
        assertEquals(known(256), kotlin.evidence)
        assertTrue(kotlin.origins.filterIsInstance<ArgumentOrigin.LocalVariable>().any { it.name == "keySize" })
        assertEquals(ArgumentEvidence.Alternatives(setOf(MetadataValue.Integer(192), MetadataValue.Integer(256))),
            argument("alternativeSize").evidence)
        val unknown = argument("unknownSize")
        assertEquals(ArgumentEvidence.Unknown, unknown.evidence)
        assertTrue(unknown.origins.filterIsInstance<ArgumentOrigin.CallerParameter>().any { it.name?.name == "externalSize" })
        assertEquals(ArgumentEvidence.Unknown, argument("wideningLoop").evidence)
    }

    @Test
    fun `reconstruct string expressions and retain actual parameter and named field origins across jars`() {
        val rows = fullScan.occurrences
        fun algorithm(method: String) = find(rows, method, "java/security/MessageDigest", "getInstance").arguments.single()
        val composed = algorithm("stringComposition")
        assertEquals(known("SHA-256"), composed.evidence)
        assertEquals("algorithm", composed.parameterName?.name)
        assertTrue(composed.origins.filterIsInstance<ArgumentOrigin.LocalVariable>().any { it.name == "algorithm" })
        assertTrue(composed.origins.filterIsInstance<ArgumentOrigin.LocalVariable>().any { it.name == "digestBits" })
        val legacy = algorithm("legacyStringComposition")
        assertEquals(known("SHA-256"), legacy.evidence)
        assertTrue(legacy.origins.filterIsInstance<ArgumentOrigin.Computation>().any { it.operation == "fresh string builder" })
        assertEquals(ArgumentEvidence.Unknown, algorithm("mutableBuilder").evidence)
        val kotlinText = find(rows, "computedKotlinAlgorithm", "javax/crypto/Mac", "getInstance").arguments.single()
        assertEquals(known("HmacSHA256"), kotlinText.evidence)
        assertTrue(kotlinText.origins.filterIsInstance<ArgumentOrigin.LocalVariable>().any { it.name == "algorithm" })
        val field = algorithm("fieldAlgorithm")
        assertEquals(known("SHA-384"), field.evidence)
        assertEquals(ArgumentOrigin.Field(FieldSignature("net/codesup/cbom/fixture/extension/ExtraConstants", "NAMED_DIGEST", "Ljava/lang/String;"),
            FieldOriginKind.STATIC_INITIALIZER), field.origins.filterIsInstance<ArgumentOrigin.Field>().single())
        val size = find(rows, "fieldSize", "java/security/KeyPairGenerator", "initialize").arguments.single()
        assertEquals(known(3072), size.evidence)
        assertTrue(size.origins.filterIsInstance<ArgumentOrigin.Field>().any { it.signature.name == "NAMED_SIZE" && it.kind == FieldOriginKind.STATIC_INITIALIZER })
        val unresolved = rows.map { it.invocation }.filter { it.caller.name == "unresolvedFields" }.map { it.arguments.single() }
        assertEquals(2, unresolved.size)
        assertTrue(unresolved.all { it.evidence == ArgumentEvidence.Unknown })
        assertEquals(setOf("CONFIGURED_ALGORITHM", "MUTABLE_ALGORITHM"), unresolved.flatMap { it.origins }
            .filterIsInstance<ArgumentOrigin.Field>().map { it.signature.name }.toSet())
        assertTrue(unresolved.flatMap { it.origins }.filterIsInstance<ArgumentOrigin.Field>().all { it.kind == FieldOriginKind.UNRESOLVED_VALUE })
        val redacted = algorithm("redactedComputed")
        assertEquals(ArgumentEvidence.NotDisclosed, redacted.evidence)
        assertFalse(redacted.toString().contains("NOT_A_REAL_SECRET"))
        val reached = fullScan.implementationTrace.publicApiCalls.single { it.caller.signature.name == "reachedCrypto" }
        assertEquals(known("SHA-224"), reached.invocation.arguments.single().evidence)
        assertTrue(reached.invocation.arguments.single().origins.filterIsInstance<ArgumentOrigin.LocalVariable>().any { it.name == "algorithm" })
    }

    @Test
    fun `distinguish documented semantic constant names from actual bytecode origins`() {
        val mode = find(fullScan.occurrences, "inlinedMode", "javax/crypto/Cipher", "init").arguments.first()
        assertEquals(known(1), mode.evidence)
        assertEquals(mapOf<MetadataValue, String>(MetadataValue.Integer(1) to "Cipher.ENCRYPT_MODE"), mode.semanticLabels)
        assertTrue(mode.origins.none { it is ArgumentOrigin.Field }) // javac inlined the field
        assertTrue(mode.origins.any { it is ArgumentOrigin.Literal })
        val digest = find(fullScan.occurrences, "directCalls", "java/security/MessageDigest", "getInstance")
        assertEquals("algorithm", digest.arguments.single().parameterName?.name)
        val caller = find(fullScan.occurrences, "directCalls", "java/security/MessageDigest", "digest").arguments.single()
        assertTrue(caller.origins.filterIsInstance<ArgumentOrigin.CallerParameter>().any { it.name?.name == "dummyData" })
    }

    @Test
    fun `normalize case aliases OIDs and Bouncy Castle digest classes to one canonical asset`() {
        val inventory = fullScan.cryptoInventory
        val aliases = inventory.findings.filter { it.occurrence.invocation.caller.name == "aliases" }
        assertEquals(5, aliases.size)
        val sha256 = CanonicalAlgorithms.hash("SHA-256")
        assertTrue(aliases.all { it.procedure.algorithm == AlgorithmEvidence.Known(sha256) })
        val asset = inventory.assets.single { it.algorithm == sha256 }
        assertEquals("2.16.840.1.101.3.4.2.1", asset.algorithm.oid)
        assertEquals("SHA-2", asset.algorithm.family)
        assertTrue(aliases.all { finding -> asset.evidence.any { it.findingId == finding.id && it.certainty == CandidateCertainty.KNOWN } })
        assertEquals(5, aliases.map { it.occurrence.id }.distinct().size)
        val lower = aliases.single { it.occurrence.invocation.arguments.firstOrNull()?.evidence == known("sha-256") }
        val source = assertIs<AlgorithmSource.Argument>(lower.procedure.algorithmSource)
        assertEquals(known("sha-256"), source.argument.evidence)
        val aliasBranch = aliases.single { it.occurrence.invocation.arguments.firstOrNull()?.evidence is ArgumentEvidence.Alternatives }
        assertIs<ArgumentEvidence.Alternatives>(assertIs<AlgorithmSource.Argument>(aliasBranch.procedure.algorithmSource).argument.evidence)
        assertTrue(aliases.any { it.rule.pack.id == "bouncycastle-lightweight" && it.procedure.algorithmSource is AlgorithmSource.ApiType })
        assertEquals(inventory, ClasspathScanner().normalize(fullScan))
    }

    @Test
    fun `normalize transformations procedures and named parameter properties without inventing defaults`() {
        val findings = fullScan.cryptoInventory.findings.filter { it.occurrence.invocation.caller.name == "procedureTypes" }
        fun factory(token: String) = findings.single { it.occurrence.invocation.arguments.first().evidence == known(token) &&
            it.occurrence.invocation.invoked.owner == "javax/crypto/Cipher" }
        fun algorithm(finding: CryptoFinding) = assertIs<AlgorithmEvidence.Known>(finding.procedure.algorithm).algorithm
        val bare = algorithm(factory("AES"))
        assertEquals("AES", bare.name)
        assertNull(bare.mode); assertNull(bare.padding)
        val gcm = factory("AES/GCM/NoPadding")
        assertEquals("AES-GCM", algorithm(gcm).name)
        assertEquals(CryptoPrimitive.AEAD, algorithm(gcm).primitive)
        assertEquals("GCM", algorithm(gcm).mode)
        assertEquals("NoPadding", algorithm(gcm).padding)
        assertEquals(known("BC"), gcm.procedure.parameters.single { it.role == ParameterRole.PROVIDER }.evidence)
        val cbc = algorithm(factory("AES/CBC/PKCS5Padding"))
        assertEquals(CryptoPrimitive.BLOCK_CIPHER, cbc.primitive)
        assertNotEquals(cbc.id, algorithm(gcm).id)
        val rsaCipher = algorithm(factory("RSA/ECB/PKCS1Padding"))
        assertNull(rsaCipher.mode) // "ECB" is only a JCA RSA transformation placeholder
        assertEquals("RSAES-PKCS1", rsaCipher.family)
        val signature = algorithm(findings.single { it.service == CryptoService.SIGNATURE })
        assertEquals("RSASSA-PKCS1", signature.family)
        assertEquals("SHA-256", signature.digest)
        assertNotEquals(rsaCipher.id, signature.id)
        assertEquals("HMAC-SHA-256", algorithm(findings.single { it.service == CryptoService.MAC }).name)
        assertEquals("FFDH", algorithm(findings.single { it.service == CryptoService.KEY_AGREEMENT }).name)
        assertEquals(CryptoPrimitive.KEY_GENERATION, algorithm(findings.single { it.service == CryptoService.KEY_PAIR_GENERATOR }).primitive)
        assertEquals(CryptoPrimitive.KEY_TYPE, algorithm(findings.single { it.service == CryptoService.KEY_FACTORY }).primitive)
        assertEquals("PBKDF2-SHA-256", algorithm(findings.single { it.service == CryptoService.KEY_DERIVATION }).name)
        assertEquals("DRBG", algorithm(findings.single { it.service == CryptoService.RANDOM }).name)
        assertEquals("TLS 1.3", algorithm(findings.single { it.service == CryptoService.TLS }).name)
        val fixedSize = fullScan.cryptoInventory.findings.single { it.occurrence.invocation.caller.name == "fixedKeyTransformation" }
        assertEquals("AES-128-GCM", algorithm(fixedSize).name)
        assertEquals(128, algorithm(fixedSize).keySizeBits)
        assertEquals(known(128), fixedSize.procedure.parameters.single { it.role == ParameterRole.KEY_SIZE }.evidence)

        val specs = fullScan.cryptoInventory.findings.filter { it.occurrence.invocation.caller.name == "jcaParameterSpecifications" }
        val curve = specs.single { it.occurrence.invocation.invoked.owner.endsWith("ECGenParameterSpec") }.procedure.parameters.single()
        assertEquals(known("nist/P-256"), curve.evidence)
        assertEquals(known("prime256v1"), curve.sourceArgument?.evidence)
        val tag = specs.single { it.occurrence.invocation.invoked.owner.endsWith("GCMParameterSpec") }.procedure.parameters.single { it.role == ParameterRole.TAG_SIZE }
        assertEquals(known(128), tag.evidence)
        assertEquals(ParameterUnit.BITS, tag.role.unit)
        assertTrue(specs.all { it.procedure.algorithm == AlgorithmEvidence.Unresolved(UnresolvedReason.NOT_APPLICABLE) })
    }

    @Test
    fun `preserve argument provenance and uncertainty rather than inventing receiver associations`() {
        val inventory = fullScan.cryptoInventory
        val keyConfig = inventory.findings.single { it.occurrence.invocation.caller.name == "arithmeticSize" && it.role == ProcedureRole.CONFIGURATION }
        assertIs<AlgorithmSource.Receiver>(keyConfig.procedure.algorithmSource)
        assertEquals("AES", assertIs<AlgorithmEvidence.Known>(keyConfig.procedure.algorithm).algorithm.name)
        val size = keyConfig.procedure.parameters.single { it.role == ParameterRole.KEY_SIZE }
        assertEquals(known(256), size.evidence)
        assertEquals(keyConfig.occurrence.invocation.arguments.single(), size.sourceArgument)
        assertTrue(size.sourceArgument!!.origins.filterIsInstance<ArgumentOrigin.LocalVariable>().any { it.name == "keySize" })
        val unusual = inventory.findings.single { it.occurrence.invocation.caller.name == "unusualKeySize" && it.role == ProcedureRole.CONFIGURATION }
        assertEquals(known(1536), unusual.procedure.parameters.single { it.role == ParameterRole.KEY_SIZE }.evidence)
        val mode = inventory.findings.single { it.occurrence.invocation.caller.name == "inlinedMode" }
        assertEquals(AlgorithmEvidence.Unresolved(UnresolvedReason.RECEIVER_NOT_LINKED), mode.procedure.algorithm)
        assertTrue(mode.procedure.functions.isEmpty())
        val direction = mode.procedure.parameters.single { it.role == ParameterRole.OPERATION_MODE }
        assertEquals(known("encrypt"), direction.evidence)
        assertEquals(known(1), direction.sourceArgument?.evidence)
        assertEquals("Cipher.ENCRYPT_MODE", direction.sourceArgument?.semanticLabels?.get(MetadataValue.Integer(1)))
        val branches = inventory.findings.filter { it.occurrence.invocation.caller.name == "branchCalls" }
        val alternative = branches.single { it.procedure.algorithm is AlgorithmEvidence.Alternatives }
        val candidates = assertIs<AlgorithmEvidence.Alternatives>(alternative.procedure.algorithm).algorithms.map { it.name }.toSet()
        assertEquals(setOf("SHA-1", "SHA-256"), candidates)
        assertTrue(inventory.assets.filter { it.algorithm.name in candidates && it.algorithm.primitive == CryptoPrimitive.HASH }
            .all { asset -> asset.evidence.any { it.findingId == alternative.id && it.certainty == CandidateCertainty.ALTERNATIVE } })
        val partial = inventory.findings.single { it.occurrence.invocation.caller.name == "partialAlternative" }
        val partialEvidence = assertIs<AlgorithmEvidence.Partial>(partial.procedure.algorithm)
        assertEquals(setOf(CanonicalAlgorithms.hash("SHA-256")), partialEvidence.algorithms)
        assertEquals(UnresolvedReason.UNRECOGNIZED_IDENTIFIER, partialEvidence.reason)
        assertTrue(inventory.assets.single { it.algorithm == CanonicalAlgorithms.hash("SHA-256") }.evidence.any { it.findingId == partial.id && it.certainty == CandidateCertainty.PARTIAL })
        assertTrue(branches.any { it.procedure.algorithm == AlgorithmEvidence.Unresolved(UnresolvedReason.UNKNOWN_ARGUMENT) })
        assertTrue(branches.any { it.procedure.algorithm == AlgorithmEvidence.Unresolved(UnresolvedReason.NOT_DISCLOSED) })
    }

    @Test
    fun `receiver identities correlate aliases and replacement without mixing independent generators`() {
        val findings = receiverFindings("distinctAndReconfigured")
        val factories = findings.filter { it.role == ProcedureRole.FACTORY }
        val configurations = findings.filter { it.role == ProcedureRole.CONFIGURATION }
        val operations = findings.filter { it.role == ProcedureRole.OPERATION }
        assertEquals(2, factories.size)
        assertEquals(2, factories.map { it.occurrence.invocation.producedObject }.distinct().size)
        assertEquals(listOf("RSA", "AES", "RSA"), operations.map { assertIs<AlgorithmEvidence.Known>(it.procedure.algorithm).algorithm.name })
        assertEquals(listOf(3072, 128, 4096), operations.map { operation ->
            val size = operation.correlation!!.effectiveParameters.single { it.parameter.role == ParameterRole.KEY_SIZE }
            val config = configurations.single { it.id == size.sourceFindingId }
            val receiver = operation.correlation!!.receiver!!.candidates.single()
            assertEquals(config.occurrence.invocation.receiverState!!.candidates.single().identity, receiver.identity)
            assertEquals(config.id, receiver.configuration.getValue("initialization").calls.single().findingId)
            val factory = factories.single { it.occurrence.invocation.producedObject == receiver.identity }
            assertEquals(setOf(factory.id), assertIs<AlgorithmSource.Receiver>(operation.procedure.algorithmSource).factoryFindingIds)
            assertEquals(config.occurrence.invocation.arguments.single(), size.parameter.sourceArgument)
            assertIs<MetadataValue.Integer>(assertIs<ArgumentEvidence.Known>(size.parameter.evidence).value).value
        })
    }

    @Test
    fun `receiver alternatives keep separate factory sources and configuration alternatives retain absence`() {
        val receiver = receiverFindings("receiverAlternatives").single { it.role == ProcedureRole.OPERATION }
        assertEquals(setOf(CanonicalAlgorithms.hash("SHA-256"), CanonicalAlgorithms.hash("SHA-384")),
            assertIs<AlgorithmEvidence.Alternatives>(receiver.procedure.algorithm).algorithms)
        assertEquals(2, receiver.correlation!!.receiver!!.candidates.size)
        assertFalse(receiver.correlation!!.receiver!!.hasUnknownAlternative)
        val branches = receiverFindings("configurationAlternatives")
        val operation = branches.single { it.role == ProcedureRole.OPERATION }
        val state = operation.correlation!!.receiver!!.candidates.single().configuration.getValue("initialization")
        assertFalse(state.mayBeAbsent)
        assertEquals(branches.filter { it.role == ProcedureRole.CONFIGURATION }.map { it.id }.toSet(), state.calls.map { it.findingId }.toSet())
        assertTrue(operation.correlation!!.effectiveParameters.isEmpty())
        val optional = receiverFindings("maybeConfigured").single { it.role == ProcedureRole.OPERATION }
        assertTrue(optional.correlation!!.receiver!!.candidates.single().configuration.getValue("initialization").mayBeAbsent)
        assertTrue(optional.correlation!!.effectiveParameters.isEmpty())
        for (op in receiverFindings("ambiguousAlias").filter { it.role == ProcedureRole.OPERATION }) {
            val configs = op.correlation!!.receiver!!.candidates.single().configuration.getValue("initialization")
            assertEquals(2, configs.calls.size)
            assertTrue(op.correlation!!.effectiveParameters.isEmpty())
        }
    }

    @Test
    fun `parameter spec aliases link approved metadata with constructor and configuration provenance`() {
        for ((method, role, value) in listOf(
            Triple("parameterObject", ParameterRole.TAG_SIZE, 128),
            Triple("bcParameterObject", ParameterRole.KEY_SIZE, 3072),
        )) {
            val findings = receiverFindings(method)
            val spec = findings.single { it.role == ProcedureRole.PARAMETER_SPECIFICATION }
            val config = findings.single { it.role == ProcedureRole.CONFIGURATION }
            val operation = findings.single { it.role == ProcedureRole.OPERATION }
            val configLink = config.correlation!!.effectiveParameters.single { it.parameter.role == role }
            assertEquals(spec.id, configLink.sourceFindingId)
            assertEquals(known(value), configLink.parameter.evidence)
            val inherited = operation.correlation!!.effectiveParameters.single { it.parameter.role == role }
            assertEquals(spec.id, inherited.sourceFindingId)
            assertEquals(listOf(config.id), inherited.viaFindingIds)
            assertEquals(configLink.parameter.sourceArgument, inherited.parameter.sourceArgument)
            assertTrue(config.correlation!!.arguments.values.any { objects ->
                objects.candidates.any { it.creation.calls.any { call -> call.findingId == spec.id } }
            })
        }
        val bc = receiverFindings("bcInterface").single { it.role == ProcedureRole.OPERATION }
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.hash("SHA3-384")), bc.procedure.algorithm)
    }

    @Test
    fun `unknown effects and external object alternatives weaken rather than discard earlier evidence`() {
        for (method in listOf("unknownEffect", "fieldEscape", "exceptionalConfiguration")) {
            val operation = receiverFindings(method).single { it.role == ProcedureRole.OPERATION }
            val state = operation.correlation!!.receiver!!.candidates.single()
            assertTrue(state.invalidated, method)
            assertTrue(state.configuration.getValue("initialization").calls.isNotEmpty(), method)
            assertIs<AlgorithmEvidence.Partial>(operation.procedure.algorithm)
            assertTrue(operation.correlation!!.effectiveParameters.isEmpty())
        }
        val mixed = receiverFindings("externalAlternative").single { it.role == ProcedureRole.OPERATION }
        assertTrue(mixed.correlation!!.receiver!!.hasUnknownAlternative)
        assertEquals(setOf(CanonicalAlgorithms.hash("SHA-256")), assertIs<AlgorithmEvidence.Partial>(mixed.procedure.algorithm).algorithms)
        val external = receiverFindings("externalOnly").single()
        assertTrue(external.correlation!!.receiver!!.hasUnknownAlternative)
        assertTrue(external.correlation!!.receiver!!.candidates.isEmpty())
        assertEquals(AlgorithmEvidence.Unresolved(UnresolvedReason.RECEIVER_NOT_LINKED), external.procedure.algorithm)
        val loop = receiverFindings("loopAllocation").single { it.role == ProcedureRole.OPERATION }
        assertTrue(loop.correlation!!.receiver!!.candidates.single().repeated)
        assertIs<AlgorithmEvidence.Partial>(loop.procedure.algorithm)
        assertTrue(loop.correlation!!.effectiveParameters.isEmpty())
    }

    @Test
    fun `custom rule packs opt in to receiver effects without adding library-specific analyzer logic`() {
        val owner = "javax/crypto/KeyGenerator"
        val factory = MethodSignature(owner, "getInstance", "(Ljava/lang/String;)L$owner;")
        val init = MethodSignature(owner, "init", "(I)V")
        fun knowledgeBase(withEffects: Boolean): CryptoKnowledgeBase {
            val pack = object : CryptoRulePack {
                override val info = RulePackInfo("custom-state-test", "1.0", listOf("fixture rule contract"))
                override val metadata = MetadataAllowlist.of(mapOf(
                    ArgumentKey(factory, 0) to setOf(MetadataValue.Text("AES")),
                    ArgumentKey(init, 0) to setOf(MetadataValue.Integer(128)),
                ))
                override val rules = cryptoRules({ "fixture rule contract" }) {
                    rule(owner, factory.name, factory.descriptor, ProcedureRole.FACTORY, CryptoService.KEY_GENERATOR,
                        effect = if (withEffects) CallEffect(ReceiverEffect.NONE, freshResult = true) else null) { call ->
                        val (algorithm, source) = call.algorithmFrom(0) { value ->
                            CanonicalAlgorithms.keyGeneration("AES").takeIf { value == MetadataValue.Text("AES") }
                        }
                        ProcedureNormalization(algorithm, source)
                    }
                    rule(owner, init.name, init.descriptor, ProcedureRole.CONFIGURATION, CryptoService.KEY_GENERATOR,
                        effect = if (withEffects) CallEffect(ReceiverEffect.CONFIGURE, configurationSlot = "custom-size") else null) { call ->
                        receiverProcedure(listOf(call.parameter(0, ParameterRole.KEY_SIZE)))
                    }
                    rule(owner, "generateKey", "()Ljavax/crypto/SecretKey;", ProcedureRole.OPERATION, CryptoService.KEY_GENERATOR,
                        effect = if (withEffects) CallEffect(ReceiverEffect.PRESERVE) else null) {
                        receiverProcedure(functions = setOf(CryptoFunction.GENERATE_KEY))
                    }
                }
            }
            return CryptoKnowledgeBase(listOf(pack))
        }
        fun operation(withEffects: Boolean) = ClasspathScanner(knowledgeBase = knowledgeBase(withEffects))
            .scan(Classpath.of(listOf(fixtureJar)), listOf(ApiTarget.JdkCrypto),
                analysisBoundary = AnalysisBoundary(trace = ImplementationTraceOptions(traceJdkBodies = false)))
            .cryptoInventory.findings.single {
                it.occurrence.invocation.caller.name == "distinctAndReconfigured" && it.role == ProcedureRole.OPERATION
            }
        val linked = operation(true)
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.keyGeneration("AES")), linked.procedure.algorithm)
        assertEquals(known(128), linked.correlation!!.effectiveParameters.single().parameter.evidence)
        assertTrue("custom-size" in linked.correlation!!.receiver!!.candidates.single().configuration)
        val unlinked = operation(false)
        assertEquals(AlgorithmEvidence.Unresolved(UnresolvedReason.RECEIVER_NOT_LINKED), unlinked.procedure.algorithm)
        assertTrue(unlinked.correlation!!.receiver!!.hasUnknownAlternative)
    }

    @Test
    fun `normalize Bouncy Castle parameterized digest variants and keep unknown compositions separate`() {
        val findings = fullScan.cryptoInventory.findings.filter { it.occurrence.invocation.caller.name == "lightweight" }
        fun at(name: String) = findings.single { it.occurrence.invocation.invoked.owner.endsWith("/$name") }
        val sha3 = at("SHA3Digest")
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.hash("SHA3-256")), sha3.procedure.algorithm)
        val digestLength = sha3.procedure.parameters.single { it.role == ParameterRole.DIGEST_SIZE }
        assertEquals(known(256), digestLength.evidence)
        assertTrue(digestLength.sourceArgument!!.origins.filterIsInstance<ArgumentOrigin.LocalVariable>().any { it.name == "digestBits" })
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.hash("SHA-512/224")), at("SHA512tDigest").procedure.algorithm)
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.hash("SHAKE128")), at("SHAKEDigest").procedure.algorithm)
        val hmac = at("HMac")
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.hmac()), hmac.procedure.algorithm)
        assertEquals(ArgumentEvidence.Unknown, hmac.procedure.parameters.single { it.role == ParameterRole.UNDERLYING_DIGEST }.evidence)
        assertEquals(at("SHA256Digest").id, hmac.correlation!!.arguments.getValue(0).candidates.single().creation.calls.single().findingId)
        val gcm = at("GCMBlockCipher")
        assertEquals(AlgorithmEvidence.Unresolved(UnresolvedReason.INCOMPLETE_PARAMETERS), gcm.procedure.algorithm)
        assertEquals(known("GCM"), gcm.procedure.parameters.single { it.role == ParameterRole.MODE }.evidence)
        assertEquals(at("AESEngine").id, gcm.correlation!!.arguments.getValue(0).candidates.single().creation.calls.single().findingId)
        val rsa = at("RSAKeyGenerationParameters")
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.keyGeneration("RSA")), rsa.procedure.algorithm)
        assertEquals(known(3072), rsa.procedure.parameters.single { it.role == ParameterRole.KEY_SIZE }.evidence)
        assertEquals(known(100), rsa.procedure.parameters.single { it.role == ParameterRole.CERTAINTY }.evidence)
        assertEquals(known(128), at("AEADParameters").procedure.parameters.single { it.role == ParameterRole.TAG_SIZE }.evidence)
    }

    @Test
    fun `normalized implementation evidence can be traced to client roots and excludes unused implementation methods`() {
        val inventory = fullScan.cryptoInventory
        val all = inventory.findings.map { it.occurrence } + inventory.unclassified.map { it.occurrence }
        val roots = all.filter { it.origin == OccurrenceOrigin.CLIENT_REFERENCE }.map { it.id }.toSet()
        assertEquals(fullScan.occurrences.size, roots.size)
        val traced = all.filter { it.origin == OccurrenceOrigin.REACHED_IMPLEMENTATION }
        assertTrue(traced.isNotEmpty())
        assertTrue(traced.all { it.clientEntryPointIds.isNotEmpty() && roots.containsAll(it.clientEntryPointIds) })
        assertTrue(all.none { it.invocation.caller.name in setOf("unusedCrypto", "unused", "callInternal") })
        val reached = inventory.findings.single { it.occurrence.invocation.caller.name == "reachedCrypto" }
        assertEquals(AlgorithmEvidence.Known(CanonicalAlgorithms.hash("SHA-224")), reached.procedure.algorithm)
        assertEquals(extensionJar.toString(), reached.occurrence.artifact.location)
        assertEquals(3, reached.occurrence.clientEntryPointIds.size)
        assertTrue(inventory.unclassified.any { it.occurrence.invocation.invoked == extraSignature && it.reason == UnclassifiedReason.NO_RULE })
    }

    @Test
    fun `new rule packs identify and normalize additional libraries without scanner changes`() {
        val rule = CryptoRule("fixture-mode", extraSignature, ProcedureRole.FACTORY, CryptoService.DIGEST, "fixture API contract") { call ->
            val (algorithm, source) = call.algorithmFrom(0) { value ->
                CanonicalAlgorithms.hash("SHA-224").takeIf { value == MetadataValue.Text("MODE_A") }
            }
            ProcedureNormalization(algorithm, source, listOf(call.parameter(0, ParameterRole.ALGORITHM), call.parameter(1, ParameterRole("fixtureFlag"))))
        }
        val pack = object : CryptoRulePack {
            override val info = RulePackInfo("fixture-extension-test", "1.0", listOf("fixture API contract"))
            override val dependencies = listOf(CryptoDependencySelector("example", "fixture-extension"))
            override val metadata = MetadataAllowlist.of(mapOf(ArgumentKey(extraSignature, 0) to setOf(MetadataValue.Text("MODE_A")),
                ArgumentKey(extraSignature, 1) to setOf(MetadataValue.Integer(17))))
            override val rules = listOf(rule)
        }
        val knowledgeBase = StandardCryptoKnowledgeBase.withAdditional(pack)
        val classpath = Classpath(listOf(ClasspathEntry(fixtureJar, fixtureComponent), ClasspathEntry(extensionJar, extensionComponent)))
        val plan = CryptoLibraryIdentification.identify(classpath, includeJdk = false, knowledgeBase = knowledgeBase)
        assertEquals(listOf(extensionJar), plan.identifiedLibraries.map { it.path })
        assertEquals(listOf(fixtureJar), plan.searchScope.entries.map { it.path })
        val inventory = ClasspathScanner(knowledgeBase = knowledgeBase).scan(plan).cryptoInventory
        val custom = inventory.findings.filter { it.rule.pack.id == pack.info.id }
        assertEquals(2, custom.size)
        assertTrue(custom.any { it.procedure.algorithm == AlgorithmEvidence.Known(CanonicalAlgorithms.hash("SHA-224")) })
        assertTrue(custom.any { it.procedure.algorithm == AlgorithmEvidence.Unresolved(UnresolvedReason.NOT_DISCLOSED) })
        assertTrue(inventory.unclassified.any { it.occurrence.invocation.invoked.name == "configure" && it.occurrence.invocation.invoked.descriptor == "(Ljava/lang/String;)V" })
        assertEquals(known(17), custom.first { it.procedure.algorithm is AlgorithmEvidence.Known }.procedure.parameters.single { it.role.name == "fixtureFlag" }.evidence)

        val conflicting = object : CryptoRulePack {
            override val info = RulePackInfo("conflict-test", "1.0", emptyList())
            override val rules = listOf(rule)
        }
        val result = ClasspathScanner(knowledgeBase = CryptoKnowledgeBase(listOf(pack, conflicting))).scan(plan).cryptoInventory
        assertEquals(2, result.unclassified.count { it.reason == UnclassifiedReason.AMBIGUOUS_RULE })
        assertTrue(result.assets.isEmpty())
    }

    @Test
    fun `resolve ConstantValue fields from effective classpath and Java 17 concatenation bootstrap`(@TempDir temp: Path) {
        val first = Files.createDirectory(temp.resolve("first"))
        val second = Files.createDirectory(temp.resolve("second"))
        fun constant(root: Path, value: String) {
            val writer = ClassWriter(0)
            writer.visit(V1_8, ACC_PUBLIC or ACC_FINAL, "fixture/NamedConstant", null, "java/lang/Object", null)
            writer.visitField(ACC_PUBLIC or ACC_STATIC or ACC_FINAL, "DIGEST_ALGORITHM", "Ljava/lang/String;", null, value).visitEnd()
            writer.visitEnd()
            writeClass(root, "fixture/NamedConstant", writer)
        }
        constant(first, "SHA-256")
        constant(second, "SHA-512")
        val writer = ClassWriter(0)
        writer.visit(V17, ACC_PUBLIC, "fixture/ModernCaller", null, "java/lang/Object", null)
        writer.visitMethod(ACC_PUBLIC or ACC_STATIC, "field", "()V", null, null).apply {
            visitCode()
            visitFieldInsn(GETSTATIC, "fixture/NamedConstant", "DIGEST_ALGORITHM", "Ljava/lang/String;")
            visitMethodInsn(INVOKESTATIC, "java/security/MessageDigest", "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;", false)
            visitInsn(POP); visitInsn(RETURN); visitMaxs(1, 0); visitEnd()
        }
        writer.visitMethod(ACC_PUBLIC or ACC_STATIC, "concat", "()V", null, null).apply {
            visitCode()
            visitIntInsn(SIPUSH, 192); visitIntInsn(BIPUSH, 64); visitInsn(IADD)
            visitInvokeDynamicInsn("makeConcatWithConstants", "(I)Ljava/lang/String;", Handle(H_INVOKESTATIC,
                "java/lang/invoke/StringConcatFactory", "makeConcatWithConstants",
                "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;", false),
                "SHA-\u0001")
            visitMethodInsn(INVOKESTATIC, "java/security/MessageDigest", "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;", false)
            visitInsn(POP); visitInsn(RETURN); visitMaxs(2, 0); visitEnd()
        }
        writer.visitEnd()
        writeClass(first, "fixture/ModernCaller", writer)
        val result = ClasspathScanner().scan(Classpath.of(listOf(first, second)), listOf(ApiTarget.JdkCrypto),
            analysisBoundary = AnalysisBoundary(trace = ImplementationTraceOptions(traceJdkBodies = false)))
        val field = result.occurrences.single { it.invocation.caller.name == "field" }.invocation.arguments.single()
        assertEquals(known("SHA-256"), field.evidence)
        assertEquals(ArgumentOrigin.Field(FieldSignature("fixture/NamedConstant", "DIGEST_ALGORITHM", "Ljava/lang/String;"),
            FieldOriginKind.CONSTANT_VALUE_ATTRIBUTE), field.origins.single())
        val concat = result.occurrences.single { it.invocation.caller.name == "concat" }.invocation.arguments.single()
        assertEquals(known("SHA-256"), concat.evidence)
        assertTrue(concat.origins.filterIsInstance<ArgumentOrigin.Computation>().any { it.operation == "string concatenation" })
        assertTrue(result.diagnostics.any { it.code == DiagnosticCode.SHADOWED_CLASS })
    }

    @Test
    fun `recover formal names from debug slots and leave stripped names absent`(@TempDir temp: Path) {
        val api = ClassWriter(0)
        api.visit(V1_8, ACC_PUBLIC, "fixture/DebugApi", null, "java/lang/Object", null)
        val descriptor = "(JLjava/lang/String;I)V"
        api.visitMethod(ACC_PUBLIC or ACC_STATIC, "named", descriptor, null, null).apply {
            visitCode()
            val start = Label(); val end = Label()
            visitLabel(start); visitInsn(RETURN); visitLabel(end)
            visitLocalVariable("wide", "J", null, start, end, 0)
            visitLocalVariable("algorithm", "Ljava/lang/String;", null, start, end, 2)
            visitLocalVariable("keySize", "I", null, start, end, 3)
            visitMaxs(0, 4); visitEnd()
        }
        api.visitMethod(ACC_PUBLIC or ACC_STATIC, "stripped", "(Ljava/lang/String;)V", null, null).apply {
            visitCode(); visitInsn(RETURN); visitMaxs(0, 1); visitEnd()
        }
        api.visitEnd()
        val jar = temp.resolve("debug-api.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { output ->
            output.putNextEntry(JarEntry("fixture/DebugApi.class")); output.write(api.toByteArray()); output.closeEntry()
        }
        val caller = ClassWriter(0)
        caller.visit(V1_8, ACC_PUBLIC, "fixture/DebugCaller", null, "java/lang/Object", null)
        caller.visitMethod(ACC_PUBLIC or ACC_STATIC, "call", "()V", null, null).apply {
            visitCode(); visitLdcInsn(17L); visitLdcInsn("SHA-256"); visitIntInsn(SIPUSH, 256)
            visitMethodInsn(INVOKESTATIC, "fixture/DebugApi", "named", descriptor, false)
            visitLdcInsn("SHA-256"); visitMethodInsn(INVOKESTATIC, "fixture/DebugApi", "stripped", "(Ljava/lang/String;)V", false)
            visitInsn(RETURN); visitMaxs(4, 0); visitEnd()
        }
        caller.visitEnd()
        val root = Files.createDirectory(temp.resolve("classes"))
        writeClass(root, "fixture/DebugCaller", caller)
        val method = MethodSignature("fixture/DebugApi", "named", descriptor)
        val metadata = MetadataAllowlist.of(mapOf(
            ArgumentKey(method, 0) to setOf(MetadataValue.LongInteger(17L)),
            ArgumentKey(method, 1) to setOf(MetadataValue.Text("SHA-256")),
            ArgumentKey(method, 2) to setOf(MetadataValue.Integer(256)),
        ))
        val result = ClasspathScanner().scan(Classpath.of(listOf(root, jar)), listOf(ApiTarget.Jar(jar)), metadata)
        val arguments = result.occurrences.single { it.invocation.invoked.name == "named" }.invocation.arguments
        assertEquals(listOf("wide", "algorithm", "keySize"), arguments.map { it.parameterName?.name })
        assertTrue(arguments.all { it.parameterName?.source == ParameterNameSource.LOCAL_VARIABLE_TABLE })
        assertEquals(listOf(ArgumentEvidence.Known(MetadataValue.LongInteger(17L)), known("SHA-256"), known(256)), arguments.map { it.evidence })
        val stripped = result.occurrences.single { it.invocation.invoked.name == "stripped" }.invocation.arguments.single()
        assertNull(stripped.parameterName)
        assertEquals(ArgumentEvidence.NotDisclosed, stripped.evidence)
    }

    @Test
    fun `do not use stale ConstantValue attributes overwritten by an initializer`(@TempDir temp: Path) {
        val constants = ClassWriter(0)
        constants.visit(V1_8, ACC_PUBLIC or ACC_FINAL, "fixture/OverwrittenConstant", null, "java/lang/Object", null)
        constants.visitField(ACC_PUBLIC or ACC_STATIC or ACC_FINAL, "NAMED", "Ljava/lang/String;", null, "SHA-256").visitEnd()
        constants.visitMethod(ACC_STATIC, "<clinit>", "()V", null, null).apply {
            visitCode()
            visitLdcInsn("SHA-384")
            visitFieldInsn(PUTSTATIC, "fixture/OverwrittenConstant", "NAMED", "Ljava/lang/String;")
            visitInsn(RETURN); visitMaxs(1, 0); visitEnd()
        }
        constants.visitEnd()
        writeClass(temp, "fixture/OverwrittenConstant", constants)
        val caller = ClassWriter(0)
        caller.visit(V1_8, ACC_PUBLIC, "fixture/ConstantCaller", null, "java/lang/Object", null)
        caller.visitMethod(ACC_PUBLIC or ACC_STATIC, "call", "()V", null, null).apply {
            visitCode()
            visitFieldInsn(GETSTATIC, "fixture/OverwrittenConstant", "NAMED", "Ljava/lang/String;")
            visitMethodInsn(INVOKESTATIC, "java/security/MessageDigest", "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;", false)
            visitInsn(POP); visitInsn(RETURN); visitMaxs(1, 0); visitEnd()
        }
        caller.visitEnd()
        writeClass(temp, "fixture/ConstantCaller", caller)
        val result = ClasspathScanner().scan(Classpath.of(listOf(temp)), listOf(ApiTarget.JdkCrypto),
            analysisBoundary = AnalysisBoundary(trace = ImplementationTraceOptions(traceJdkBodies = false)))
        val argument = result.occurrences.single().invocation.arguments.single()
        assertEquals(known("SHA-384"), argument.evidence)
        assertEquals(FieldOriginKind.STATIC_INITIALIZER, argument.origins.filterIsInstance<ArgumentOrigin.Field>().single().kind)
    }

    companion object {
        private val javaClassEntry = "net/codesup/cbom/fixture/JavaCryptoFixture.class"
        private val fixtureComponent = ComponentIdentity("example", "fixture-app", "1", "pkg:maven/example/fixture-app@1")
        private val extensionComponent = ComponentIdentity("example", "fixture-extension", "1")
        private val runtimePaths = System.getProperty("cbom.fixture.runtime").split(File.pathSeparator)
            .map { Path.of(it).toAbsolutePath().normalize() }
        private val fixtureJar = Path.of(System.getProperty("cbom.fixture.application")).toAbsolutePath().normalize()
        private val extensionJar = Path.of(System.getProperty("cbom.fixture.extension")).toAbsolutePath().normalize()
        private val resolvedComponents = System.getProperty("cbom.fixture.components").lineSequence().filter { it.isNotBlank() }.associate { line ->
            val (path, group, name, version) = line.split('\t')
            Path.of(path).toAbsolutePath().normalize() to ComponentIdentity(group, name, version)
        }
        private val bcJar = resolvedComponents.entries.single { it.value.group == "org.bouncycastle" }.key
        private val extraSignature = MethodSignature("net/codesup/cbom/fixture/extension/ExtraApi", "configure", "(Ljava/lang/String;IJ)V")
        private val fullPlan by lazy {
            val entries = runtimePaths.map { path ->
                when {
                    path == fixtureJar -> ClasspathEntry(path, fixtureComponent, ClasspathRole.APPLICATION)
                    else -> ClasspathEntry(path, resolvedComponents[path], ClasspathRole.RUNTIME_DEPENDENCY)
                }
            } + ClasspathEntry(extensionJar, extensionComponent, ClasspathRole.RUNTIME_DEPENDENCY)
            CryptoLibraryIdentification.identify(Classpath(entries), listOf(ApiTarget.Dependency("example", "fixture-extension", "1")),
                boundary = AnalysisBoundary(implementationPackagePrefixes = setOf("net.codesup.cbom.fixture.support")))
        }
        private val fullScan by lazy(::scanFullFixture)
        private fun scanFullFixture() =
            ClasspathScanner().scan(fullPlan,
                MetadataAllowlist.of(mapOf(
                    ArgumentKey(extraSignature, 0) to setOf(MetadataValue.Text("MODE_A")),
                    ArgumentKey(extraSignature, 1) to setOf(MetadataValue.Integer(17)),
                    ArgumentKey(MethodSignature("java/security/MessageDigest", "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;"), 0)
                        to setOf(MetadataValue.Text("CUSTOM-TEST-HASH")),
                )))

        private fun known(value: String) = ArgumentEvidence.Known(MetadataValue.Text(value))
        private fun known(value: Int) = ArgumentEvidence.Known(MetadataValue.Integer(value))
        private fun receiverFindings(method: String) = fullScan.cryptoInventory.findings.filter {
            it.occurrence.invocation.caller.owner.endsWith("/ReceiverFlowFixture") &&
                it.occurrence.invocation.caller.name == method
        }.sortedBy { it.occurrence.invocation.instructionIndex }
        private fun find(rows: List<CallOccurrence>, caller: String, owner: String, method: String) =
            rows.map { it.invocation }.single { it.caller.name == caller && it.invoked.owner == owner && it.invoked.name == method }
        private fun fixtureClassBytes() = JarFile(fixtureJar.toFile()).use { jar ->
            jar.getInputStream(jar.getJarEntry(javaClassEntry)).use { it.readAllBytes() }
        }
        private fun sha256(path: Path) = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)))
        private fun writeClass(root: Path, internalName: String, writer: ClassWriter) {
            val file = root.resolve("$internalName.class")
            Files.createDirectories(file.parent)
            Files.write(file, writer.toByteArray())
        }
    }
}
