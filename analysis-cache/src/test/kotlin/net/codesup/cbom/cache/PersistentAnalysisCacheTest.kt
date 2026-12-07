package net.codesup.cbom.cache

import kotlinx.serialization.builtins.serializer
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.*

class PersistentAnalysisCacheTest {
    private val key = CacheKey.of(CacheKind.ARTIFACT_INDEX, "fingerprint")
    private val serializer = String.serializer()

    @Test
    fun `sessions publish only on commit and honor completeness`(@TempDir temp: Path) {
        val cache = PersistentAnalysisCache(temp)
        val writer = cache.session()
        writer.stage(key, serializer, "first", complete = false)
        writer.commit()
        assertNull(cache.session().read(key, serializer))
        assertEquals(1, writer.statistics().byKind.getValue(key.kind).skippedIncomplete)
        writer.stage(key, serializer, "complete", complete = true)
        assertTrue(writer.needsSnapshotVerification)
        assertNull(cache.session().read(key, serializer))
        writer.commit()
        assertEquals("complete", cache.session().read(key, serializer))
        writer.stage(key, serializer, "discarded", complete = true)
        writer.discard()
        assertEquals("complete", cache.session().read(key, serializer))
    }

    @Test
    fun `strict typed decoding and validation reject wrong payloads even with correct envelope`(@TempDir temp: Path) {
        val cache = PersistentAnalysisCache(temp)
        assertTrue(cache.write(key, "not json".toByteArray()))
        val reader = cache.session()
        assertNull(reader.read(key, serializer))
        assertTrue(cache.write(key, byteArrayOf(34, 0xC0.toByte(), 0x80.toByte(), 34)))
        assertNull(reader.read(key, serializer))
        assertTrue(cache.write(key, "\"valid JSON\"".toByteArray()))
        assertNull(reader.read(key, serializer) { it == "different payload" })
        assertEquals(3, reader.statistics().invalidEntries)
    }

    @Test
    fun `key binding checksum and trailing data are checked`(@TempDir temp: Path) {
        val cache = PersistentAnalysisCache(temp)
        val writer = cache.session()
        writer.stage(key, serializer, "valid", complete = true)
        writer.commit()
        val path = cache.entriesDirectory.resolve(key.fileName)
        val other = CacheKey.of(CacheKind.CLIENT_ARTIFACT, "different")
        Files.copy(path, cache.entriesDirectory.resolve(other.fileName))
        val reader = cache.session()
        assertNull(reader.read(other, serializer))
        val original = Files.readAllBytes(path)
        Files.write(path, original + byteArrayOf(0))
        assertNull(reader.read(key, serializer))
        original[original.lastIndex - 1] = (original[original.lastIndex - 1].toInt() xor 1).toByte()
        Files.write(path, original)
        assertNull(reader.read(key, serializer))
        assertEquals(3, reader.statistics().invalidEntries)
    }

    @Test
    fun `session encoding budget bounds queued entries`(@TempDir temp: Path) {
        val cache = PersistentAnalysisCache(temp, maxEntryBytes = 20, maxPendingBytes = 24)
        val writer = cache.session()
        writer.stage(key, serializer, "a".repeat(100), complete = true)
        writer.stage(key, serializer, "a".repeat(14), complete = true)
        val second = CacheKey.of(key.kind, "second")
        writer.stage(second, serializer, "b".repeat(14), complete = true)
        writer.commit()
        assertEquals(2, writer.statistics().byKind.getValue(key.kind).skippedSize)
        assertEquals(1, writer.statistics().writes)
        assertEquals("a".repeat(14), cache.session().read(key, serializer))
        assertNull(cache.session().read(second, serializer))
    }
}
