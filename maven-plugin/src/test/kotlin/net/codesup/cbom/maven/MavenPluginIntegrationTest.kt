package net.codesup.cbom.maven

import com.fasterxml.jackson.databind.ObjectMapper
import net.codesup.cbom.export.CbomProperties
import net.codesup.cbom.integration.fixture.BuildAdapterFixture
import net.codesup.cbom.integration.fixture.BuildAdapterFixture.Companion.Coordinate
import net.codesup.cbom.integration.fixture.MockUpload
import net.codesup.cbom.integration.fixture.assertEquivalentRegeneratedCbom
import org.cyclonedx.Version
import org.cyclonedx.parsers.JsonParser
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.jar.JarFile
import kotlin.test.*

class MavenPluginIntegrationTest {
    @Test
    fun `real Maven example lifecycle exports phase 9 and phase 10 evidence`(@TempDir temp: Path) {
        val executable = mavenExecutable()
        assumeTrue(executable != null, "Maven executable required for offline CLI integration test")
        val version = System.getProperty("cbom.maven.version")
        val repository = Files.createDirectory(temp.resolve("repository"))
        stagePlugin(repository, version)
        // The example is compiled by Maven, including its resources, using the real compiler
        // and resources plugins and the actual resolved cryptographic library JARs.
        stageExampleArtifacts(repository)
        stageExternalPlugin(repository, "cbom.maven.exampleCompiler", "maven-compiler-plugin")
        stageExternalPlugin(repository, "cbom.maven.exampleResources", "maven-resources-plugin")
        val settings = Files.writeString(temp.resolve("settings.xml"), "<settings/>")
        val project = copyExample(temp.resolve("example"))
        val arguments = listOf("-Dcbom.plugin.version=$version", "-Dcbom.repository.url=${repository.toUri()}")
        val maven = requireNotNull(executable)
        fun build(vararg options: String) = runMaven(maven, project, repository, settings,
            arguments + options + "process-classes")

        assertFalse(Files.exists(project.resolve("target")), "Only checked-in sources and POM are copied")
        val generated = build()
        assertTrue(generated.contains("generate-cryptographic-inventory"), generated)
        assertTrue(generated.contains("CBOM generated at"), generated)
        assertFalse(generated.contains("CBOM upload succeeded"))
        val file = project.resolve("target/reports/cbom.json")
        val resource = project.resolve("target/classes/crypto-example.properties")
        assertTrue(Files.readString(resource).contains("rsa.key.bits=2048"))
        MavenExampleCbomAssertions(file).verify()
        val demonstration = runExample(project, "net.codesup.cbom.examples.CryptoExample")
        assertTrue(demonstration.contains("Transitive Commons Codec SHA3-224 digest length: 28"), demonstration)
        assertTrue(demonstration.contains("Santuario StAX XML signature verified: true"), demonstration)
        assertTrue(demonstration.contains("Santuario StAX XML encryption round trip: true"), demonstration)
        assertTrue(demonstration.contains("JDK XML signature verified: true"), demonstration)
        val original = Files.readAllBytes(file)

        val cached = build()
        assertTrue(Regex("CBOM analysis cache: [1-9][0-9]* hits").containsMatchIn(cached), cached)
        assertEquivalentRegeneratedCbom(original, Files.readAllBytes(file))

        // The scanner's actual JVM system properties are not the application's supplied inputs.
        val hostOverride = runMaven(maven, project, repository, settings,
            arguments + listOf("-Dcbom.cacheMode=BYPASS", "process-classes"),
            jvmOptions = listOf("-Dcbom.example.sha3.bits=224"))
        assertTrue(hostOverride.contains("CBOM analysis cache: 0 hits, 0 misses, 0 writes"), hostOverride)
        assertEquivalentRegeneratedCbom(original, Files.readAllBytes(file), "Ambient JVM properties influenced the configured analysis")

        // Changed classpath resources and explicit analysis inputs must affect the new scan
        // even with the cache enabled. Neither value becomes an unconditional constant.
        Files.writeString(project.resolve("src/main/resources/crypto-example.properties"), "rsa.key.bits=4096\n")
        val updated = build("-Dcbom.example.sha3.configuredBits=384")
        assertTrue(Regex("CBOM analysis cache: [1-9][0-9]* hits").containsMatchIn(updated), updated)
        assertTrue(Files.readString(resource).contains("rsa.key.bits=4096"))
        MavenExampleCbomAssertions(file, rsaBits = 4096, sha3Bits = 384).verify()
        val changed = Files.readAllBytes(file)
        build("-Dcbom.example.sha3.configuredBits=384", "-Dcbom.cacheMode=BYPASS")
        val bypassed = Files.readAllBytes(file)
        assertEquivalentRegeneratedCbom(changed, bypassed)

        MockUpload().use { server ->
            val result = runMaven(maven, project, repository, settings, arguments + "cbom:upload", server.environment)
            assertTrue(result.contains("CBOM upload succeeded"), result)
            assertFalse(result.contains("CBOM generated at"))
            assertFalse(result.contains("test-only-token"))
            server.assertUploaded(file)
            assertContentEquals(bypassed, Files.readAllBytes(file))
        }
        MockUpload().use { server ->
            val fixtureUser = "fixture-user"
            val fixturePassword = "fixture-password"
            val environment = server.environment + mapOf(
                "CBOMKIT_BASE_URL" to "invalid-server-url",
                "CBOMKIT_BASIC_USERNAME" to fixtureUser,
                "CBOMKIT_BASIC_PASSWORD" to fixturePassword,
            )
            val result = runMaven(maven, project, repository, settings, arguments + listOf(
                "-Pcbomkit-vps", "-Dcbom.upload.baseUrl=${server.environment.getValue("CBOMKIT_BASE_URL")}", "cbom:upload",
            ), environment)
            assertTrue(result.contains("CBOM upload succeeded"), result)
            assertFalse(result.contains("CBOM generated at"))
            assertFalse(result.contains(fixturePassword))
            val authorization = java.util.Base64.getEncoder().encodeToString("$fixtureUser:$fixturePassword".toByteArray())
            server.assertUploaded(file, "Basic $authorization")
            assertContentEquals(bypassed, Files.readAllBytes(file))
        }
    }

    @Test
    fun `rendering example finds JCA usage in transitive PDFBox bytecode`(@TempDir temp: Path) {
        val executable = mavenExecutable()
        assumeTrue(executable != null, "Maven executable required for offline CLI integration test")
        val version = System.getProperty("cbom.maven.version")
        val repository = Files.createDirectory(temp.resolve("repository"))
        stagePlugin(repository, version)
        stageExampleArtifacts(repository, "pdfExample")
        stageExternalPlugin(repository, "cbom.maven.exampleCompiler", "maven-compiler-plugin")
        stageExternalPlugin(repository, "cbom.maven.exampleResources", "maven-resources-plugin")
        val settings = Files.writeString(temp.resolve("settings.xml"), "<settings/>")
        val project = copyExample(temp.resolve("example"), "pdfExample")
        runMaven(requireNotNull(executable), project, repository, settings,
            listOf("-Dcbom.plugin.version=$version", "-Dcbom.repository.url=${repository.toUri()}", "process-classes"))

        val pdf = project.resolve("target/example.pdf")
        assertFalse(Files.exists(pdf), "CBOM generation should work before rendering a PDF")
        val json = Files.readString(project.resolve("target/reports/cbom.json"))
        val errors = JsonParser().validate(json, Version.VERSION_17)
        assertTrue(errors.isEmpty(), "Invalid example CycloneDX CBOM: $errors")
        val mapper = ObjectMapper()
        val bom = mapper.readTree(json)
        fun componentRef(purl: String) = bom.path("components").single { it.path("purl").asText() == purl }.path("bom-ref").asText()
        fun dependenciesOf(ref: String) = bom.path("dependencies").single { it.path("ref").asText() == ref }
            .path("dependsOn").map { it.asText() }
        val app = bom.at("/metadata/component/bom-ref").asText()
        val renderer = componentRef("pkg:maven/io.github.openhtmltopdf/openhtmltopdf-pdfbox@1.2.4")
        val pdfBox = componentRef("pkg:maven/org.apache.pdfbox/pdfbox@3.0.8")
        assertEquals(listOf(renderer), dependenciesOf(app))
        assertTrue(pdfBox in dependenciesOf(renderer))

        val evidence = bom.path("properties").filter {
            it.path("name").asText() in setOf(CbomProperties.FINDING, CbomProperties.UNCLASSIFIED)
        }.map { mapper.readTree(it.path("value").asText()) }
        assertFalse(evidence.any { it.at("/occurrence/artifactRef").asText() == app })
        val writer = "org/apache/pdfbox/pdfwriter/COSWriter"
        val writerCalls = evidence.filter {
            val invocation = it.at("/occurrence/invocation")
            invocation.at("/caller/owner").asText() == writer && invocation.at("/caller/name").asText() == "write" &&
                invocation.at("/invoked/owner").asText() == "java/security/MessageDigest"
        }
        val factoryCalls = writerCalls.filter { it.at("/occurrence/invocation/invoked/name").asText() == "getInstance" }
        val baselineFactory = factoryCalls.single { it.at("/occurrence/invocation/context").isNull }
        assertEquals(pdfBox, baselineFactory.at("/occurrence/artifactRef").asText())
        val factory = factoryCalls.single { it.at("/occurrence/invocation/context/root/owner").asText() == writer }
        assertEquals(pdfBox, factory.at("/occurrence/artifactRef").asText())
        assertEquals("DECLARED_ENTRYPOINT", factory.at("/occurrence/invocation/context/rootKind").asText())
        assertEquals("SHA-256", factory.at("/occurrence/invocation/arguments/0/evidence/value/value").asText())
        assertEquals("KNOWN", factory.at("/algorithm/status").asText())
        val algorithmRef = factory.at("/algorithm/algorithmRefs").single().asText()
        val asset = bom.path("components").single { it.path("bom-ref").asText() == algorithmRef }
        assertEquals("cryptographic-asset", asset.path("type").asText())
        assertEquals("SHA-256", asset.path("name").asText())
        assertTrue(writerCalls.any {
            it.at("/occurrence/invocation/invoked/name").asText() == "digest" &&
                it.at("/occurrence/artifactRef").asText() == pdfBox &&
                it.at("/algorithm/status").asText() == "KNOWN" &&
                it.at("/algorithm/algorithmRefs").any { ref -> ref.asText() == algorithmRef }
        })

        runExample(project, "net.codesup.cbom.examples.RenderPdf", "pdfExample", listOf(pdf.toString()))
        val document = Files.readString(pdf, Charsets.ISO_8859_1)
        assertTrue(document.startsWith("%PDF-"))
        assertContains(document, Regex("""/ID\s*\[\s*[<(]"""))
    }

    @Test
    fun `packaged Maven goals resolve runtime inputs and independently upload prior CBOM`(@TempDir temp: Path) {
        val executable = mavenExecutable()
        assumeTrue(executable != null, "Maven executable required for offline CLI integration test")
        val fixture = BuildAdapterFixture(temp)
        val version = System.getProperty("cbom.maven.version")
        stagePlugin(fixture.repository, version)
        val settings = Files.writeString(temp.resolve("settings.xml"), "<settings/>")
        val project = Files.createDirectory(temp.resolve("maven-project"))
        val dependencies = listOf(Coordinate("example", "helper", "1"),
            Coordinate("example", "runtime-only", "1", "runtime"),
            Coordinate("example", "test-only", "1", "test"), Coordinate("example", "provided", "1", "provided"))
        fun pom(name: String, dependencies: List<Coordinate>) =
            BuildAdapterFixture.pom("example", name, "1", dependencies).replace("</project>", """
                <properties><maven.compiler.release>8</maven.compiler.release></properties>
                <build><plugins><plugin>
                  <groupId>net.codesup.cbom</groupId><artifactId>cbom-extract-maven-plugin</artifactId><version>$version</version>
                  <configuration>
                    <additionalApiDependencies><dependency>example:crypto-api:1</dependency></additionalApiDependencies>
                    <traceJdkBodies>false</traceJdkBodies><interprocedural>true</interprocedural>
                    <entryPoints><entryPoint>example.App#use()V</entryPoint></entryPoints>
                    <interproceduralMaxDepth>5</interproceduralMaxDepth>
                    <interproceduralMaxRecursiveVisits>3</interproceduralMaxRecursiveVisits>
                    <interproceduralMaxDispatchTargets>2</interproceduralMaxDispatchTargets>
                  </configuration>
                </plugin></plugins></build>
                </project>
            """.trimIndent())
        Files.writeString(project.resolve("pom.xml"), pom("fixture-app", dependencies))
        // Build the fixture's production/test outputs independently; the Mojo is invoked just
        // as by `mvn compile cbom:generate` but the offline fixture does not need compiler plugins.
        fixture.compileApplication(project.resolve("target/classes"))
        val tests = Files.createDirectories(project.resolve("target/test-classes/fixture/testonly"))
        JarFile(fixture.testOnly.toFile()).use { jar ->
            jar.getInputStream(jar.getJarEntry("fixture/testonly/TestOnly.class")).use {
                Files.copy(it, tests.resolve("TestOnly.class"))
            }
        }
        val generation = runMaven(requireNotNull(executable), project, fixture.repository, settings, "generate", version)
        assertTrue(generation.contains("CBOM generated at"), generation)
        val file = project.resolve("target/reports/cbom.json")
        fixture.assertCbom(file)
        fixture.assertDeclaredEntrypoint(file)
        val original = Files.readAllBytes(file)
        val cached = runMaven(executable, project, fixture.repository, settings, "generate", version, qualified = false)
        assertTrue(Regex("CBOM analysis cache: [1-9][0-9]* hits").containsMatchIn(cached), cached)
        assertEquivalentRegeneratedCbom(original, Files.readAllBytes(file))

        // Explicit provided input is a distinct role with no guessed coordinates; marking it
        // as a crypto API JAR prevents its unreached SHA-1 method from seeding findings.
        val pom = project.resolve("pom.xml")
        val basePom = Files.readString(pom)
        Files.writeString(pom, basePom.replace("</configuration>", """
            <providedArtifacts><artifact>${fixture.provided}</artifact></providedArtifacts>
            <additionalApiJars><jar>${fixture.provided}</jar></additionalApiJars>
            </configuration>
        """.trimIndent()))
        runMaven(executable, project, fixture.repository, settings, "generate", version)
        val mapper = ObjectMapper()
        val providedBom = mapper.readTree(Files.readString(file))
        val provided = providedBom.path("components").single { it.path("name").asText() == "provided-1.jar" }
        val provenance = mapper.readTree(provided.path("properties").single {
            it.path("name").asText() == "net.codesup.cbom:artifact"
        }.path("value").asText())
        assertEquals("PROVIDED", provenance.path("role").asText())
        assertFalse(provided.has("purl"))
        assertFalse(providedBom.path("components").any { it.path("name").asText() == "SHA-1" })
        Files.writeString(pom, basePom)
        runMaven(executable, project, fixture.repository, settings, "generate", version)
        assertEquivalentRegeneratedCbom(original, Files.readAllBytes(file))

        // No resolved classpath or compiler required for upload, even if a runtime dependency
        // is missing. The upload goal has no lifecycle phase or dependency resolution request.
        val upload = Files.createDirectory(temp.resolve("upload-project"))
        Files.writeString(upload.resolve("pom.xml"), pom("upload-only", listOf(Coordinate("example", "not-present", "1"))))
        val copied = upload.resolve("target/reports/cbom.json")
        Files.createDirectories(copied.parent)
        Files.copy(file, copied)
        MockUpload().use { server ->
            val result = runMaven(executable, upload, fixture.repository, settings, "upload", version, server.environment)
            assertTrue(result.contains("CBOM upload succeeded"), result)
            assertFalse(result.contains("CBOM generated at"))
            assertFalse(result.contains("test-only-token"))
            assertFalse(Files.exists(upload.resolve("target/classes")))
            server.assertUploaded(copied)
        }
    }

    @Test
    fun `Maven publication POM and descriptor agree on plugin identity and goal semantics`() {
        val version = System.getProperty("cbom.maven.version")
        val pom = Files.readString(Path.of(System.getProperty("cbom.maven.pom")))
        assertTrue(pom.contains("<artifactId>cbom-extract-maven-plugin</artifactId>"))
        assertTrue(pom.contains("<packaging>maven-plugin</packaging>"))
        assertTrue(pom.contains("<version>$version</version>"))
        for (dependency in listOf("build-integration", "cbomkit-client", "cyclonedx-export")) {
            assertTrue(pom.contains("<artifactId>$dependency</artifactId>"))
        }
        val descriptor = JarFile(System.getProperty("cbom.maven.jar")).use { jar ->
            jar.getInputStream(jar.getJarEntry("META-INF/maven/plugin.xml")).reader().readText()
        }
        assertTrue(descriptor.contains("<version>$version</version>"))
        val generate = descriptor.substringAfter("<goal>generate</goal>").substringBefore("</mojo>")
        val upload = descriptor.substringAfter("<goal>upload</goal>").substringBefore("</mojo>")
        assertTrue(generate.contains("<requiresDependencyResolution>runtime</requiresDependencyResolution>"))
        assertTrue(generate.contains("<phase>process-classes</phase>"))
        for (parameter in listOf("entryPoints", "interproceduralMaxDepth", "interproceduralMaxRecursiveVisits", "interproceduralMaxDispatchTargets"))
            assertTrue(generate.contains("<name>$parameter</name>"))
        assertFalse(upload.contains("<requiresDependencyResolution>"))
        assertFalse(upload.contains("<phase>"))
        for (parameter in listOf("uploadBaseUrl", "uploadAuthMode", "uploadAllowInsecureHttp"))
            assertTrue(upload.contains("<name>$parameter</name>"))
    }

    private fun copyExample(destination: Path, fixture: String = "example"): Path {
        val source = Path.of(System.getProperty("cbom.maven.$fixture"))
        Files.createDirectories(destination)
        Files.copy(source.resolve("pom.xml"), destination.resolve("pom.xml"))
        Files.walk(source.resolve("src")).use { paths ->
            paths.filter(Files::isRegularFile).forEach { file ->
                val target = destination.resolve(source.relativize(file))
                Files.createDirectories(target.parent)
                Files.copy(file, target)
            }
        }
        return destination
    }

    private data class ResolvedArtifact(val coordinate: Coordinate, val jar: Path)

    private fun resolvedArtifacts(property: String) = System.getProperty(property).lineSequence()
        .filter { it.isNotBlank() }.map { line ->
            val (group, name, version, file) = line.split('\t')
            ResolvedArtifact(Coordinate(group, name, version), Path.of(file))
        }.toList()

    private fun install(repository: Path, artifact: ResolvedArtifact, dependencies: List<Coordinate> = emptyList(),
                        packaging: String = "jar") {
        val coordinate = artifact.coordinate
        val directory = repository.resolve(coordinate.group.replace('.', '/')).resolve(coordinate.name).resolve(coordinate.version)
        Files.createDirectories(directory)
        val base = "${coordinate.name}-${coordinate.version}"
        val destination = directory.resolve("$base.jar")
        if (Files.exists(destination)) {
            assertEquals(-1L, Files.mismatch(destination, artifact.jar), "Conflicting fixture JARs for $coordinate")
        } else Files.copy(artifact.jar, destination)
        val pom = directory.resolve("$base.pom")
        if (!Files.exists(pom) || packaging == "maven-plugin") {
            Files.writeString(pom, BuildAdapterFixture.pom(coordinate.group, coordinate.name,
                coordinate.version, dependencies, packaging))
        }
    }

    private fun stagePlugin(repository: Path, version: String) {
        // The JVM runtime closure has already been resolved by Gradle; flatten it only in
        // this isolated fixture repository so no Maven Central or user .m2 state is needed.
        // The standard published POM is separately inspected by the descriptor test.
        val runtime = resolvedArtifacts("cbom.maven.artifacts")
        runtime.forEach { install(repository, it) }
        install(repository, ResolvedArtifact(Coordinate("net.codesup.cbom", "cbom-extract-maven-plugin", version),
            Path.of(System.getProperty("cbom.maven.jar"))), runtime.map { it.coordinate }, "maven-plugin")
    }

    private fun stageExampleArtifacts(repository: Path, fixture: String = "example") {
        val artifacts = resolvedArtifacts("cbom.maven.${fixture}Runtime")
        val included = artifacts.map { it.coordinate }.toSet()
        val edges = System.getProperty("cbom.maven.${fixture}RuntimeEdges").lineSequence().filter { it.isNotBlank() }.map { line ->
            val fields = line.split('\t')
            assertEquals(6, fields.size)
            Coordinate(fields[0], fields[1], fields[2]) to Coordinate(fields[3], fields[4], fields[5])
        }.filter { it.first in included && it.second in included }.groupBy({ it.first }, { it.second })
        for (artifact in artifacts) {
            install(repository, artifact)
            // The plugin realm is intentionally flattened in this private repository;
            // the example classpath is not. Keep actual resolved application edges so
            // Maven sees transitive dependencies and the scanner verifies their provenance.
            val coordinate = artifact.coordinate
            val directory = repository.resolve(coordinate.group.replace('.', '/')).resolve(coordinate.name).resolve(coordinate.version)
            Files.writeString(directory.resolve("${coordinate.name}-${coordinate.version}.pom"),
                BuildAdapterFixture.pom(coordinate.group, coordinate.name, coordinate.version, edges[coordinate].orEmpty().distinct()))
        }
    }

    /** Execute the Maven-compiled example with the same isolated fixture runtime artifacts. */
    private fun runExample(project: Path, mainClass: String, fixture: String = "example", arguments: List<String> = emptyList()): String {
        val java = Path.of(System.getProperty("java.home"), "bin", if (System.getProperty("os.name").startsWith("Windows")) "java.exe" else "java")
        val classpath = (listOf(project.resolve("target/classes")) + resolvedArtifacts("cbom.maven.${fixture}Runtime").map { it.jar })
            .joinToString(File.pathSeparator)
        val outputFile = Files.createTempFile(project, "example-", ".log")
        val process = ProcessBuilder(listOf(java.toString(), "-cp", classpath, mainClass) + arguments)
            .directory(project.toFile()).redirectErrorStream(true).redirectOutput(outputFile.toFile()).start()
        if (!process.waitFor(90, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            fail("Maven example did not finish in time")
        }
        val output = Files.readString(outputFile)
        assertEquals(0, process.exitValue(), output)
        return output
    }

    private fun stageExternalPlugin(repository: Path, property: String, name: String) {
        // Each lifecycle plugin has its own resolved JVM dependency closure and Maven realm.
        // Only the private test repository uses flattened POMs; the JARs are unmodified.
        val artifacts = resolvedArtifacts(property)
        val plugin = artifacts.single { it.coordinate.group == "org.apache.maven.plugins" && it.coordinate.name == name }
        val dependencies = artifacts - plugin
        dependencies.forEach { install(repository, it) }
        install(repository, plugin, dependencies.map { it.coordinate }, "maven-plugin")
    }

    private fun mavenExecutable(): Path? {
        System.getenv("CBOM_MAVEN_EXECUTABLE")?.let { return Path.of(it).also { path -> require(Files.isExecutable(path)) } }
        return System.getenv("PATH").orEmpty().split(File.pathSeparator).map { Path.of(it, "mvn") }
            .firstOrNull(Files::isExecutable)
    }

    private fun runMaven(executable: Path, project: Path, repository: Path, settings: Path, goal: String, version: String,
                         environment: Map<String, String> = System.getenv().filterKeys { !it.startsWith("CBOMKIT_") },
                         qualified: Boolean = true): String =
        runMaven(executable, project, repository, settings,
            listOf(if (qualified) "net.codesup.cbom:cbom-extract-maven-plugin:$version:$goal" else "cbom:$goal"), environment)

    private fun runMaven(executable: Path, project: Path, repository: Path, settings: Path, arguments: List<String>,
                         environment: Map<String, String> = System.getenv().filterKeys { !it.startsWith("CBOMKIT_") },
                         jvmOptions: List<String> = emptyList()): String {
        val outputFile = Files.createTempFile(project, "maven-", ".log")
        val process = ProcessBuilder(listOf(executable.toString(), "-o", "-B", "-ntp", "-Dstyle.color=never",
            "-Dmaven.repo.local=$repository", "-s", settings.toString(), "-gs", settings.toString()) + arguments)
            .directory(project.toFile()).redirectErrorStream(true).redirectOutput(outputFile.toFile())
        process.environment().apply {
            clear()
            putAll(environment.filterKeys { it !in setOf("MAVEN_ARGS", "MAVEN_OPTS") })
            put("JAVA_HOME", System.getProperty("java.home"))
            // Explicit test-only launch JVM options, not inherited developer Maven options.
            if (jvmOptions.isNotEmpty()) put("MAVEN_OPTS", jvmOptions.joinToString(" "))
        }
        val running = process.start()
        if (!running.waitFor(90, TimeUnit.SECONDS)) {
            running.destroyForcibly()
            fail("Offline Maven plugin integration timed out")
        }
        val output = Files.readString(outputFile)
        assertEquals(0, running.exitValue(), output)
        return output
    }
}
