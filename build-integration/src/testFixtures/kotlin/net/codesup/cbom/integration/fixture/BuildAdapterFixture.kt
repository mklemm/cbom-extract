package net.codesup.cbom.integration.fixture

import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.node.ObjectNode
import com.sun.net.httpserver.HttpServer
import org.cyclonedx.Version
import org.cyclonedx.parsers.JsonParser
import java.net.InetSocketAddress
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicReference
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.*

/** Source is compiled only in this test harness; the scanner receives binary-only artifact JARs. */
class BuildAdapterFixture(val root: Path) {
    val repository: Path = Files.createDirectories(root.resolve("repository"))
    val appSource = """
        package example;
        public final class App {
            public static void use() throws Exception {
                fixture.helper.Helper.digest();
                java.security.MessageDigest.getInstance("SHA-256").digest();
            }
        }
    """.trimIndent()

    val crypto = artifact("crypto-api", "fixture.crypto.Api", """
        package fixture.crypto;
        public final class Api {
            public static java.security.MessageDigest used() throws Exception {
                return java.security.MessageDigest.getInstance("SHA-384");
            }
            public static java.security.MessageDigest unused() throws Exception {
                return java.security.MessageDigest.getInstance("SHA-512");
            }
        }
    """.trimIndent())

    val helper = artifact("helper", "fixture.helper.Helper", """
        package fixture.helper;
        public final class Helper {
            public static byte[] digest() throws Exception {
                return fixture.crypto.Api.used().digest();
            }
        }
    """.trimIndent(), listOf("crypto-api" to crypto))

    val runtimeOnly = artifact("runtime-only", "fixture.runtime.RuntimeOnly", """
        package fixture.runtime;
        public final class RuntimeOnly {
            public static void use() throws Exception { java.security.MessageDigest.getInstance("SHA-224"); }
        }
    """.trimIndent())

    val testOnly = artifact("test-only", "fixture.testonly.TestOnly", """
        package fixture.testonly;
        public final class TestOnly {
            public static void use() throws Exception { java.security.MessageDigest.getInstance("MD5"); }
        }
    """.trimIndent())

    val provided = artifact("provided", "fixture.provided.Provided", """
        package fixture.provided;
        public final class Provided {
            public static void use() throws Exception { java.security.MessageDigest.getInstance("SHA-1"); }
        }
    """.trimIndent())

    fun compileApplication(destination: Path) = compile(root.resolve("compiled-app"), destination, "example.App", appSource,
        listOf(helper, crypto))

    private fun artifact(name: String, javaName: String, source: String, dependencies: List<Pair<String, Path>> = emptyList()): Path {
        val classes = root.resolve("classes-$name")
        compile(root.resolve("source-$name"), classes, javaName, source, dependencies.map { it.second })
        val directory = Files.createDirectories(repository.resolve("example/$name/1"))
        val jar = directory.resolve("$name-1.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { output ->
            Files.walk(classes).use { paths ->
                paths.filter(Files::isRegularFile).sorted().forEach { path ->
                    output.putNextEntry(JarEntry(classes.relativize(path).toString().replace('\\', '/')).apply { time = 0 })
                    Files.copy(path, output)
                    output.closeEntry()
                }
            }
        }
        Files.writeString(directory.resolve("$name-1.pom"), pom("example", name, "1",
            dependencies.map { Coordinate("example", it.first, "1") }))
        return jar
    }

    fun assertCbom(file: Path) {
        val json = Files.readString(file)
        assertTrue(JsonParser().validate(json, Version.VERSION_17).isEmpty())
        val document = ObjectMapper().readTree(json)
        assertGeneratedSerialNumber(document)
        val application = document.path("metadata").path("component")
        assertEquals("pkg:maven/example/fixture-app@1", application.path("purl").asText())
        val applicationRef = application.path("bom-ref").asText()
        val components = document.path("components").toList()
        val names = components.map { it.path("name").asText() }.toSet()
        assertTrue(setOf("SHA-224", "SHA-256", "SHA-384", "helper", "crypto-api", "runtime-only").all(names::contains), names.toString())
        assertTrue(setOf("SHA-512", "MD5", "SHA-1", "test-only", "provided", "classpath-scanner").none(names::contains), names.toString())
        val helperComponent = components.single { it.path("purl").asText() == "pkg:maven/example/helper@1" }
        val apiComponent = components.single { it.path("purl").asText() == "pkg:maven/example/crypto-api@1" }
        val runtimeComponent = components.single { it.path("purl").asText() == "pkg:maven/example/runtime-only@1" }
        assertTrue(helperComponent.path("hashes").any { it.path("alg").asText() == "SHA-256" })
        assertTrue(apiComponent.path("hashes").any { it.path("alg").asText() == "SHA-256" })
        val helperRef = helperComponent.path("bom-ref").asText()
        val apiRef = apiComponent.path("bom-ref").asText()
        val graph = document.path("dependencies").associate { it.path("ref").asText() to it.path("dependsOn").map { ref -> ref.asText() } }
        assertTrue(helperRef in graph.getValue(applicationRef), graph.toString())
        assertTrue(runtimeComponent.path("bom-ref").asText() in graph.getValue(applicationRef), graph.toString())
        assertTrue(apiRef in graph.getValue(helperRef), graph.toString())
        assertFalse(apiRef in graph.getValue(applicationRef), "Transitive dependency must not become a direct edge")
        assertFalse(json.contains("fixture/crypto/Api.unused"), "Unreached target API body must not contribute")
        assertFalse(json.contains("TestOnly.class"))
        assertFalse(json.contains("Provided.class"))
    }

    fun assertDeclaredEntrypoint(file: Path) {
        val mapper = ObjectMapper()
        val document = mapper.readTree(Files.readString(file))
        val contexts = document.path("properties").filter { it.path("name").asText() == "net.codesup.cbom:finding" }
            .map { mapper.readTree(it.path("value").asText()).at("/occurrence/invocation/context") }.filter { it.isObject }
        assertTrue(contexts.isNotEmpty())
        assertTrue(contexts.all { it.path("rootKind").asText() == "DECLARED_ENTRYPOINT" &&
            it.at("/root/owner").asText() == "example/App" && it.at("/root/name").asText() == "use" })
        assertEquals("5", document.path("properties").single { it.path("name").asText() == "net.codesup.cbom:evidence-version" }.path("value").asText())
    }

    companion object {
        data class Coordinate(val group: String, val name: String, val version: String, val scope: String? = null)

        fun pom(group: String, name: String, version: String, dependencies: List<Coordinate>, packaging: String = "jar") =
            """
            <project xmlns="http://maven.apache.org/POM/4.0.0">
              <modelVersion>4.0.0</modelVersion><groupId>$group</groupId><artifactId>$name</artifactId>
              <version>$version</version><packaging>$packaging</packaging>
              <dependencies>
            ${dependencies.joinToString("\n") { "<dependency><groupId>${it.group}</groupId><artifactId>${it.name}</artifactId><version>${it.version}</version>" +
                    (it.scope?.let { scope -> "<scope>$scope</scope>" } ?: "") + "</dependency>" }}
              </dependencies>
            </project>
            """.trimIndent()

        private fun compile(sources: Path, destination: Path, name: String, source: String, classpath: List<Path>) {
            val java = sources.resolve(name.replace('.', '/') + ".java")
            Files.createDirectories(java.parent)
            Files.createDirectories(destination)
            Files.writeString(java, source)
            val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler())
            val args = listOf("--release", "8", "-parameters", "-g", "-d", destination.toString()) +
                (if (classpath.isEmpty()) emptyList() else listOf("-classpath", classpath.joinToString(File.pathSeparator))) +
                java.toString()
            assertEquals(0, compiler.run(null, null, null, *args.toTypedArray()))
        }
    }
}

private val generatedSerialPattern = Regex("urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")

fun assertGeneratedSerialNumber(document: JsonNode): String {
    val serial = document.path("serialNumber").asText()
    assertTrue(generatedSerialPattern.matches(serial), "Expected a UUIDv4 BOM serial number")
    return serial
}

fun assertEquivalentRegeneratedCbom(previous: ByteArray, next: ByteArray, message: String = "Unexpected changes in CBOM content") {
    val mapper = ObjectMapper()
    val old = mapper.readTree(previous) as ObjectNode
    val regenerated = mapper.readTree(next) as ObjectNode
    assertNotEquals(assertGeneratedSerialNumber(old), assertGeneratedSerialNumber(regenerated))
    old.remove("serialNumber")
    regenerated.remove("serialNumber")
    assertTrue(old == regenerated, message)
}

/** No use of developer/user credentials or external services in adapter tests. */
class MockUpload : AutoCloseable {
    private data class Request(val method: String, val authorization: String?, val bytes: ByteArray)
    private val request = AtomicReference<Request?>()
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        createContext("/") { exchange ->
            request.set(Request(exchange.requestMethod, exchange.requestHeaders.getFirst("Authorization"), exchange.requestBody.readAllBytes()))
            exchange.sendResponseHeaders(200, -1)
            exchange.close()
        }
        start()
    }
    val environment: Map<String, String> = System.getenv().filterKeys { !it.startsWith("CBOMKIT_") } +
        mapOf("CBOMKIT_BASE_URL" to "http://127.0.0.1:${server.address.port}",
            "CBOMKIT_AUTH_MODE" to "bearer", "CBOMKIT_BEARER_TOKEN" to "test-only-token",
            "CBOMKIT_MAX_ATTEMPTS" to "1")

    fun assertUploaded(file: Path, authorization: String? = "Bearer test-only-token") {
        val received = assertNotNull(request.get())
        assertEquals("POST", received.method)
        assertEquals(authorization, received.authorization)
        assertContentEquals(Files.readAllBytes(file), received.bytes)
    }

    override fun close() = server.stop(0)
}
