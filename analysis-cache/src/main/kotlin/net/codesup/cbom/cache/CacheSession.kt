package net.codesup.cbom.cache

import kotlinx.serialization.KSerializer
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.encodeToStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer

/** Per-scan counters and pending writes; publication is explicit after the caller verifies inputs. */
class CacheSession internal constructor(private val store: PersistentAnalysisCache, val mode: CacheMode) {
    private val counters = CacheKind.entries.associateWith { CacheCounters() }.toMutableMap()
    private val pending = linkedMapOf<CacheKey, ByteArray>()
    private var pendingBytes = 0L
    private var disabledReason: String? = null
    val enabled: Boolean get() = mode != CacheMode.BYPASS && disabledReason == null
    val needsSnapshotVerification: Boolean get() = pending.isNotEmpty() || counters.values.any { it.hits > 0 }

    fun disable(reason: String) {
        disabledReason = reason
        discard()
    }

    fun <T> read(key: CacheKey, serializer: KSerializer<T>, validate: (T) -> Boolean = { true }): T? {
        if (!enabled) return null
        if (mode == CacheMode.REFRESH) {
            update(key.kind) { it.copy(bypassedReads = it.bypassedReads + 1) }
            return null
        }
        return when (val result = store.read(key)) {
            is PersistentAnalysisCache.ReadResult.Hit -> {
                val decoded = try {
                    // Strict UTF-8/typed JSON; no arbitrary class instantiation. Treat malicious
                    // deep nesting as invalid even if the decoder overflows its stack.
                    val text = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(result.bytes)).toString()
                    JSON.decodeFromString(serializer, text).takeIf(validate)
                } catch (_: Exception) { null } catch (_: StackOverflowError) { null }
                if (decoded == null) {
                    invalid(key.kind)
                    null
                } else {
                    update(key.kind) { it.copy(hits = it.hits + 1) }
                    decoded
                }
            }
            PersistentAnalysisCache.ReadResult.Missing -> { update(key.kind) { it.copy(misses = it.misses + 1) }; null }
            PersistentAnalysisCache.ReadResult.Invalid -> { invalid(key.kind); null }
            PersistentAnalysisCache.ReadResult.IoFailure -> {
                update(key.kind) { it.copy(misses = it.misses + 1, ioFailures = it.ioFailures + 1) }; null
            }
        }
    }

    /** Only stage complete records containing approved evidence, never raw analyzer values. */
    @OptIn(ExperimentalSerializationApi::class)
    fun <T> stage(key: CacheKey, serializer: KSerializer<T>, value: T, complete: Boolean) {
        if (!enabled || mode == CacheMode.READ_ONLY) return
        if (!complete) {
            update(key.kind) { it.copy(skippedIncomplete = it.skippedIncomplete + 1) }
            return
        }
        val previous = pending[key]?.size ?: 0
        val limit = minOf(store.maxEntryBytes.toLong(), store.maxPendingBytes - (pendingBytes - previous)).toInt()
        if (limit <= 0) {
            update(key.kind) { it.copy(skippedSize = it.skippedSize + 1) }
            return
        }
        val bytes = try {
            val output = LimitedOutput(limit)
            JSON.encodeToStream(serializer, value, output)
            output.bytes()
        } catch (_: SizeLimitExceeded) {
            update(key.kind) { it.copy(skippedSize = it.skippedSize + 1) }
            return
        }
            catch (_: Exception) { update(key.kind) { it.copy(ioFailures = it.ioFailures + 1) }; return }
            catch (_: StackOverflowError) { update(key.kind) { it.copy(ioFailures = it.ioFailures + 1) }; return }
        if (bytes.size !in 1..store.maxEntryBytes || bytes.size > store.maxPendingBytes - (pendingBytes - previous)) {
            update(key.kind) { it.copy(skippedSize = it.skippedSize + 1) }
            return
        }
        pending[key] = bytes
        pendingBytes += bytes.size.toLong() - previous
    }

    fun commit() {
        if (enabled) for ((key, bytes) in pending) {
            if (store.write(key, bytes)) update(key.kind) { it.copy(writes = it.writes + 1) }
            else update(key.kind) { it.copy(ioFailures = it.ioFailures + 1) }
        }
        discard()
    }

    fun discard() {
        pending.clear()
        pendingBytes = 0
    }

    fun statistics(snapshotChanged: Boolean = false) = CacheStatistics(mode, counters.toMap(), snapshotChanged, disabledReason)

    private fun invalid(kind: CacheKind) = update(kind) { it.copy(misses = it.misses + 1, invalidEntries = it.invalidEntries + 1) }
    private fun update(kind: CacheKind, change: (CacheCounters) -> CacheCounters) {
        counters[kind] = change(counters.getValue(kind))
    }

    private class SizeLimitExceeded : IOException()

    /** Stop encoding as soon as the per-record or remaining session budget would be exceeded. */
    private class LimitedOutput(private val limit: Int) : OutputStream() {
        private val buffer = ByteArrayOutputStream(minOf(limit, 16 * 1024))
        override fun write(b: Int) {
            if (buffer.size() == limit) throw SizeLimitExceeded()
            buffer.write(b)
        }
        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len > limit - buffer.size()) throw SizeLimitExceeded()
            buffer.write(b, off, len)
        }
        fun bytes() = buffer.toByteArray()
    }

    private companion object {
        val JSON = Json {
            classDiscriminator = "_type"
            allowStructuredMapKeys = true
            encodeDefaults = true
            ignoreUnknownKeys = false
            isLenient = false
        }
    }
}
