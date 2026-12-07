package net.codesup.cbom.cache

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.READ
import java.security.MessageDigest

/**
 * Local, optional cache. Entries use an explicit version/key/completeness/length/SHA-256
 * envelope, not executable object serialization. Checksums detect corruption, not
 * intentional forgery by an authorized writer of the cache directory.
 */
class PersistentAnalysisCache(
    directory: Path,
    val maxEntryBytes: Int = 64 * 1024 * 1024,
    val maxPendingBytes: Long = 128L * 1024 * 1024,
) {
    /** A dedicated namespace so clear never traverses or deletes unrelated files. */
    val entriesDirectory: Path = directory.toAbsolutePath().normalize().resolve("cbom-extract-cache-v1")

    init {
        require(maxEntryBytes in 1 until Int.MAX_VALUE && maxPendingBytes > 0) { "Invalid cache size limits" }
    }

    fun session(mode: CacheMode = CacheMode.READ_WRITE) = CacheSession(this, mode)

    /** Remove only committed, regular entries owned by this schema; preserve other directory content. */
    fun clear(): Int {
        if (!Files.exists(entriesDirectory, NOFOLLOW_LINKS)) return 0
        if (!Files.isDirectory(entriesDirectory, NOFOLLOW_LINKS)) throw IOException("Cache namespace is not a directory")
        val owned = Regex("(artifact_index|client_artifact|implementation_method|contextual_analysis)-[0-9a-f]{64}\\.entry")
        var removed = 0
        Files.newDirectoryStream(entriesDirectory).use { entries ->
            for (file in entries) {
                if (owned.matches(file.fileName.toString()) && Files.isRegularFile(file, NOFOLLOW_LINKS) &&
                    Files.deleteIfExists(file)) removed++
            }
        }
        return removed
    }

    internal sealed interface ReadResult {
        data class Hit(val bytes: ByteArray) : ReadResult
        data object Missing : ReadResult
        data object Invalid : ReadResult
        data object IoFailure : ReadResult
    }

    internal fun read(key: CacheKey): ReadResult {
        val path = entriesDirectory.resolve(key.fileName)
        return try {
            if (!Files.exists(entriesDirectory, NOFOLLOW_LINKS)) return ReadResult.Missing
            if (!Files.isDirectory(entriesDirectory, NOFOLLOW_LINKS)) return ReadResult.IoFailure
            if (!Files.exists(path, NOFOLLOW_LINKS)) return ReadResult.Missing
            if (!Files.isRegularFile(path, NOFOLLOW_LINKS)) return ReadResult.Invalid
            DataInputStream(Files.newInputStream(path, READ, NOFOLLOW_LINKS).buffered()).use { input ->
                if (input.readInt() != MAGIC || input.readInt() != VERSION ||
                    input.readUTF() != key.kind.name || input.readUTF() != key.digest || !input.readBoolean())
                    return ReadResult.Invalid
                val length = input.readInt()
                if (length !in 1..maxEntryBytes) return ReadResult.Invalid
                val checksum = input.readNBytes(32)
                val payload = input.readNBytes(length)
                if (checksum.size != 32 || payload.size != length || input.read() != -1 ||
                    !MessageDigest.isEqual(checksum, sha256(payload))) return ReadResult.Invalid
                ReadResult.Hit(payload)
            }
        } catch (_: NoSuchFileException) {
            ReadResult.Missing
        } catch (_: EOFException) {
            ReadResult.Invalid
        } catch (_: java.io.UTFDataFormatException) {
            ReadResult.Invalid
        } catch (_: IOException) {
            ReadResult.IoFailure
        } catch (_: SecurityException) {
            ReadResult.IoFailure
        }
    }

    internal fun write(key: CacheKey, bytes: ByteArray): Boolean {
        if (bytes.size !in 1..maxEntryBytes) return false
        var temporary: Path? = null
        return try {
            Files.createDirectories(entriesDirectory)
            if (!Files.isDirectory(entriesDirectory, NOFOLLOW_LINKS)) return false
            val file = Files.createTempFile(entriesDirectory, ".cbom-cache-", ".tmp")
            temporary = file
            // Same-directory atomic replacement ensures concurrent readers see old or new
            // complete entries; no fallback to a non-atomic publication is attempted.
            DataOutputStream(Files.newOutputStream(file).buffered()).use { output ->
                output.writeInt(MAGIC)
                output.writeInt(VERSION)
                output.writeUTF(key.kind.name)
                output.writeUTF(key.digest)
                output.writeBoolean(true)
                output.writeInt(bytes.size)
                output.write(sha256(bytes))
                output.write(bytes)
            }
            Files.move(file, entriesDirectory.resolve(key.fileName), ATOMIC_MOVE, REPLACE_EXISTING)
            true
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        } finally {
            temporary?.let { try { Files.deleteIfExists(it) } catch (_: IOException) { } catch (_: SecurityException) { } }
        }
    }

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)

    private companion object {
        const val MAGIC = 0x43424F4D // CBOM
        const val VERSION = 1
    }
}
