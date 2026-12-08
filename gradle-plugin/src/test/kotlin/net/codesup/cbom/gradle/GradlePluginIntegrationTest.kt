package net.codesup.cbom.gradle

import com.fasterxml.jackson.databind.ObjectMapper
import net.codesup.cbom.integration.fixture.BuildAdapterFixture
import net.codesup.cbom.integration.fixture.MockUpload
import net.codesup.cbom.integration.fixture.assertEquivalentRegeneratedCbom
import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.*

class GradlePluginIntegrationTest {
    @Test
    fun `resolve separate Gradle resource output and explicit analysis system properties`(@TempDir temp: Path) {
        Files.writeString(temp.resolve("settings.gradle"), "rootProject.name = 'configuration-fixture'")
        Files.writeString(temp.resolve("build.gradle"), """
            plugins { id 'java'; id 'net.codesup.cbom' }
            group = 'example'
            version = '1'
            cbom {
                traceJdkBodies.set(false)
                resolveConfiguration.set(true)
                analysisSystemProperties.put('example.digest', 'SHA-512')
            }
        """.trimIndent())
        val source = temp.resolve("src/main/java/example/Configured.java")
        Files.createDirectories(source.parent)
        Files.writeString(source, """
            package example;
            import java.security.MessageDigest;
            import java.util.Properties;
            import java.io.InputStream;
            public class Configured {
                public static MessageDigest fromFile() throws Exception {
                    Properties props = new Properties();
                    try (InputStream input = Configured.class.getResourceAsStream("/crypto.properties")) {
                        props.load(input);
                    }
                    return MessageDigest.getInstance(props.getProperty("digest.name"));
                }
                public static MessageDigest fromSystem() throws Exception {
                    return MessageDigest.getInstance(System.getProperty("example.digest", "SHA-384"));
                }
            }
        """.trimIndent())
        val resource = temp.resolve("src/main/resources/crypto.properties")
        Files.createDirectories(resource.parent)
        Files.writeString(resource, "digest.name=SHA-256\n")
        fun build() = GradleRunner.create().withProjectDir(temp.toFile()).withPluginClasspath()
            .withArguments("generateCbom", "--offline", "--no-configuration-cache", "--stacktrace").build()
        val first = build()
        assertEquals(TaskOutcome.SUCCESS, first.task(":generateCbom")?.outcome)
        val mapper = ObjectMapper()
        fun verify(fileValue: String) {
            val bom = mapper.readTree(Files.readString(temp.resolve("build/reports/cbom.json")))
            val findings = bom.path("properties").filter { it.path("name").asText() == "net.codesup.cbom:finding" }
                .map { mapper.readTree(it.path("value").asText()) }
            fun argument(method: String) = findings.single {
                it.at("/occurrence/invocation/caller/name").asText() == method &&
                    it.at("/occurrence/invocation/invoked/name").asText() == "getInstance"
            }.at("/occurrence/invocation/arguments/0")
            for ((method, value) in listOf("fromFile" to fileValue, "fromSystem" to "SHA-512")) {
                val arg = argument(method)
                assertEquals("CONDITIONAL", arg.at("/evidence/status").asText())
                assertEquals(value, arg.at("/evidence/values/0/value").asText())
                assertTrue(arg.at("/evidence/runtimeOverridePossible").asBoolean())
            }
            val resourceOrigin = argument("fromFile").path("origins").single { it.path("kind").asText() == "CONFIGURATION_READ" }
            assertEquals("CLASSPATH_PROPERTIES", resourceOrigin.path("source").asText())
            assertEquals(temp.resolve("build/resources/main").toRealPath(),
                Path.of(resourceOrigin.at("/resource/location").asText()).toRealPath())
            assertEquals("APPLICATION", resourceOrigin.at("/resource/role").asText())
            val systemOrigin = argument("fromSystem").path("origins").single { it.path("kind").asText() == "CONFIGURATION_READ" }
            assertEquals("PROVIDED_SYSTEM_PROPERTY", systemOrigin.path("source").asText())
            // Resource-only output must not become an extra software component.
            assertTrue(bom.path("components").all { it.path("type").asText() == "cryptographic-asset" })
        }
        verify("SHA-256")
        Files.writeString(resource, "digest.name=SHA-384\n")
        val second = build()
        assertTrue(Regex("CBOM analysis cache: [1-9][0-9]* hits").containsMatchIn(second.output), second.output)
        verify("SHA-384")
    }

    @Test
    fun `generation uses resolved runtime dependencies and upload is independently callable`(@TempDir temp: Path) {
        val fixture = BuildAdapterFixture(temp)
        val build = Files.createDirectory(temp.resolve("build-project"))
        Files.writeString(build.resolve("settings.gradle"), "rootProject.name = 'fixture-app'")
        Files.writeString(build.resolve("build.gradle"), """
            plugins {
                id 'java'
                id 'net.codesup.cbom'
            }
            group = 'example'
            version = '1'
            repositories { maven { url = uri('../repository') } }
            dependencies {
                implementation 'example:helper:1'
                runtimeOnly 'example:runtime-only:1'
                testImplementation 'example:test-only:1'
                compileOnly 'example:provided:1'
            }
            tasks.withType(JavaCompile).configureEach { options.release = 8 }
            cbom {
                additionalApiDependencies.set(['example:crypto-api:1'])
                traceJdkBodies.set(false)
                interprocedural.set(true)
                entryPoints.set(['example.App#use()V'])
                interproceduralMaxDepth.set(5)
                interproceduralMaxRecursiveVisits.set(3)
                interproceduralMaxDispatchTargets.set(2)
                outputFile.set(layout.buildDirectory.file('custom/cbom.json'))
            }
        """.trimIndent())
        val source = build.resolve("src/main/java/example/App.java")
        Files.createDirectories(source.parent)
        Files.writeString(source, fixture.appSource)
        val test = build.resolve("src/test/java/example/TestSource.java")
        Files.createDirectories(test.parent)
        Files.writeString(test, """
            package example;
            class TestSource {
                void testOnly() throws Exception { java.security.MessageDigest.getInstance("MD5"); }
            }
        """.trimIndent())

        fun runner(vararg arguments: String, environment: Map<String, String> = System.getenv().filterKeys { !it.startsWith("CBOMKIT_") }) =
            GradleRunner.create().withProjectDir(build.toFile()).withPluginClasspath()
                .withArguments(arguments.toList() + listOf("--offline", "--stacktrace", "--console=plain"))
                .withEnvironment(environment)

        val first = runner("generateCbom", "--configuration-cache").build()
        assertEquals(TaskOutcome.SUCCESS, first.task(":generateCbom")?.outcome)
        assertNotNull(first.task(":compileJava"))
        assertNull(first.task(":compileTestJava"))
        assertNull(first.task(":uploadCbom"))
        val file = build.resolve("build/custom/cbom.json")
        fixture.assertCbom(file)
        fixture.assertDeclaredEntrypoint(file)
        val content = Files.readAllBytes(file)
        val second = runner("generateCbom", "--configuration-cache").build()
        assertTrue(second.output.contains("Reusing configuration cache"), second.output)
        assertTrue(Regex("CBOM analysis cache: [1-9][0-9]* hits").containsMatchIn(second.output), second.output)
        val regenerated = Files.readAllBytes(file)
        assertEquivalentRegeneratedCbom(content, regenerated)

        // A configuration error cannot truncate or replace the last valid CBOM.
        val buildFile = build.resolve("build.gradle")
        val validScript = Files.readString(buildFile)
        Files.writeString(buildFile, validScript.replace("example:crypto-api:1", "invalid-selector"))
        val failed = runner("generateCbom", "--configuration-cache").buildAndFail()
        assertTrue(failed.output.contains("Crypto API dependency selectors must be group:name"))
        assertContentEquals(regenerated, Files.readAllBytes(file))
        Files.writeString(buildFile, validScript)

        // A separate build with an unresolvable runtime dependency and no compiled main code
        // can still upload the existing CBOM. No task graph dependency on generation.
        val uploadBuild = Files.createDirectory(temp.resolve("upload-project"))
        Files.writeString(uploadBuild.resolve("settings.gradle"), "rootProject.name = 'upload-only'")
        Files.writeString(uploadBuild.resolve("build.gradle"), """
            plugins { id 'java'; id 'net.codesup.cbom' }
            repositories { maven { url = uri('../repository') } }
            dependencies { implementation 'example:not-present:1' }
            cbom { outputFile.set(layout.projectDirectory.file('existing.json')) }
        """.trimIndent())
        val existing = Files.copy(file, uploadBuild.resolve("existing.json"))
        MockUpload().use { server ->
            val result = GradleRunner.create().withProjectDir(uploadBuild.toFile()).withPluginClasspath()
                .withArguments("uploadCbom", "--offline", "--no-configuration-cache", "--stacktrace")
                .withEnvironment(server.environment).build()
            assertEquals(TaskOutcome.SUCCESS, result.task(":uploadCbom")?.outcome)
            assertNull(result.task(":generateCbom"))
            assertNull(result.task(":compileJava"))
            server.assertUploaded(existing)
            assertFalse(result.output.contains("test-only-token"))
        }
    }

    @Test
    fun `Gradle registers upload without enabling automatic generation or publication`(@TempDir temp: Path) {
        Files.writeString(temp.resolve("settings.gradle"), "rootProject.name = 'plain'")
        Files.writeString(temp.resolve("build.gradle"), "plugins { id 'java'; id 'net.codesup.cbom' }")
        val result = GradleRunner.create().withProjectDir(temp.toFile()).withPluginClasspath()
            .withArguments("build", "--dry-run", "--offline").build()
        assertFalse(result.output.contains(":generateCbom"))
        assertFalse(result.output.contains(":uploadCbom"))
    }

    @Test
    fun `use project dependency provenance and explicit server provided API binaries`(@TempDir temp: Path) {
        val fixture = BuildAdapterFixture(temp)
        val build = Files.createDirectory(temp.resolve("multi-project"))
        Files.writeString(build.resolve("settings.gradle"), "rootProject.name = 'fixture-app'; include 'helper-project'")
        Files.writeString(build.resolve("build.gradle"), """
            plugins { id 'java'; id 'net.codesup.cbom' }
            group = 'example'
            version = '1'
            repositories { maven { url = uri('../repository') } }
            dependencies { implementation project(':helper-project') }
            tasks.withType(JavaCompile).configureEach { options.release = 8 }
            cbom {
                traceJdkBodies.set(false)
                providedArtifacts.from(files('../repository/example/crypto-api/1/crypto-api-1.jar'))
                additionalApiJars.from(files('../repository/example/crypto-api/1/crypto-api-1.jar'))
            }
        """.trimIndent())
        val helper = Files.createDirectory(build.resolve("helper-project"))
        Files.writeString(helper.resolve("build.gradle"), """
            plugins { id 'java-library' }
            group = 'example'
            version = '2'
            dependencies { compileOnly files('../../repository/example/crypto-api/1/crypto-api-1.jar') }
            tasks.withType(JavaCompile).configureEach { options.release = 8 }
        """.trimIndent())
        val source = helper.resolve("src/main/java/fixture/helper/Helper.java")
        Files.createDirectories(source.parent)
        Files.writeString(source, """
            package fixture.helper;
            public final class Helper {
                public static byte[] digest() throws Exception {
                    return fixture.crypto.Api.used().digest();
                }
            }
        """.trimIndent())
        val app = build.resolve("src/main/java/example/App.java")
        Files.createDirectories(app.parent)
        Files.writeString(app, fixture.appSource)
        val result = GradleRunner.create().withProjectDir(build.toFile()).withPluginClasspath()
            .withArguments(":generateCbom", "--offline", "--configuration-cache", "--stacktrace").build()
        assertEquals(TaskOutcome.SUCCESS, result.task(":generateCbom")?.outcome)
        assertNotNull(result.task(":helper-project:compileJava"))
        val json = Files.readString(build.resolve("build/reports/cbom.json"))
        val mapper = ObjectMapper()
        val bom = mapper.readTree(json)
        val components = bom.path("components")
        val peer = components.single { it.path("purl").asText() == "pkg:maven/example/helper-project@2" }
        val provided = components.single { it.path("name").asText() == "crypto-api-1.jar" }
        val provenance = mapper.readTree(provided.path("properties").single { it.path("name").asText() == "net.codesup.cbom:artifact" }
            .path("value").asText())
        assertEquals("PROVIDED", provenance.path("role").asText())
        assertFalse(provided.has("purl"))
        assertTrue(components.any { it.path("name").asText() == "SHA-384" })
        assertFalse(components.any { it.path("name").asText() == "SHA-512" })
        val appRef = bom.path("metadata").path("component").path("bom-ref").asText()
        val edge = bom.path("dependencies").single { it.path("ref").asText() == appRef }
        assertTrue(edge.path("dependsOn").any { it.asText() == peer.path("bom-ref").asText() })
    }
}
