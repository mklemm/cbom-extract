package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.*
import net.codesup.cbom.cache.*
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS

/** Recheck typed records against present resolution and disclosure policy before consuming them. */
internal object CacheValidation {
    fun index(record: ArtifactIndexRecord, artifact: ScannedArtifact): Boolean {
        val entries = HashSet<String>()
        return record.classes.all { (entry, description) ->
            entry.endsWith(".class") && entry.split('/').all { it.isNotEmpty() && it != "." && it != ".." } &&
                '\\' !in entry && ':' !in entry && entries.add(entry) &&
                (artifact.kind != ArtifactKind.CLASS_DIRECTORY || safeDirectoryEntry(artifact, entry)) &&
                description.name.isNotBlank() && description.methods.all { it.signature.owner == description.name } &&
                description.methods.map { it.signature }.distinct().size == description.methods.size
        }
    }

    private fun safeDirectoryEntry(artifact: ScannedArtifact, entry: String): Boolean {
        var path = artifact.entry.path
        for (segment in entry.split('/')) {
            path = path.resolve(segment)
            if (Files.isSymbolicLink(path)) return false
        }
        return Files.isRegularFile(path, NOFOLLOW_LINKS)
    }

    fun invocation(call: Invocation, matcher: ApiMatcher, metadata: MetadataAllowlist,
                   contextual: Boolean, index: PublicApiIndex): Boolean {
        val matched = matcher.match(call.invoked, call.kind) ?: return false
        if (call.instructionIndex < 0 || (call.context != null) != contextual ||
            !methodExists(call.caller, index) || matched.declaration != call.match.declaration ||
            matched.targets != call.match.targets || (call.receiverState?.retainedInputs?.size ?: 0) > 32) return false
        if (call.analysisContexts().any { !context(it, index) }) return false
        return call.arguments.withIndex().all { (position, arg) ->
            if (position != arg.index) return@all false
            if (arg.orderedObjects?.let { states ->
                    arg.descriptor != "Ljava/util/List;" || states.size > 10 || states.any { it.candidates.size > 8 }
                } == true) return@all false
            val values = when (val evidence = arg.evidence) {
                is ArgumentEvidence.Known -> setOf(evidence.value)
                is ArgumentEvidence.Alternatives -> evidence.values.takeIf { it.isNotEmpty() } ?: return@all false
                // Configuration-dependent results are intentionally never persisted.
                is ArgumentEvidence.Conditional -> return@all false
                is ArgumentEvidence.Partial -> evidence.values.takeIf { contextual && it.isNotEmpty() } ?: return@all false
                ArgumentEvidence.Unknown, ArgumentEvidence.NotDisclosed -> emptySet()
            }
            arg.origins.none { it is ArgumentOrigin.ConfigurationRead } &&
                values.all { metadata.permits(call.match.declaration, position, it) } &&
                arg.semanticLabels.all { (value, label) ->
                    value in values && metadata.label(call.match.declaration, position, value) == label
                }
        }
    }

    fun methodExists(method: MethodSignature, index: PublicApiIndex): Boolean =
        index.definition(method.owner)?.description?.methods?.any { it.signature == method } == true

    private fun context(context: AnalysisContext, index: PublicApiIndex): Boolean =
        methodExists(context.root, index) && context.callSites.all { it.instructionIndex >= 0 && methodExists(it.caller, index) } &&
            context.dispatches.map { it.callDepth }.let { depths -> depths == depths.distinct().sorted() } &&
            context.dispatches.all { dispatch ->
                context.callSites.getOrNull(dispatch.callDepth) == dispatch.site &&
                    dispatch.selected in dispatch.candidateTargets && dispatch.candidateTargets.size in 1..8 &&
                    dispatch.candidateTargets.all { methodExists(it, index) } && dispatch.receiverTypes.size in 1..8 &&
                    dispatch.receiverTypes.all { index.allocatedBody(it, dispatch.invoked, dispatch.kind)?.description?.signature == dispatch.selected } &&
                    dispatch.allocations.size in 1..8 && dispatch.allocations.map { it.receiverType }.toSet() == dispatch.receiverTypes &&
                    dispatch.allocations.all { allocation ->
                        allocation.site.instructionIndex >= 0 && methodExists(allocation.site.caller, index) &&
                            allocation.root?.let { methodExists(it, index) } == true &&
                            allocation.callSites.all { it.instructionIndex >= 0 && methodExists(it.caller, index) } &&
                            allocation.location == methodLocation(allocation.site.caller, index)
                    }
            } &&
            context.methodLocations.all { (method, location) ->
                location == methodLocation(method, index)
            }

    private fun methodLocation(method: MethodSignature, index: PublicApiIndex): MethodLocation? = index.definition(method.owner)?.let { entry ->
        val artifact = entry.artifact
        MethodLocation(entry.classEntry, artifact?.kind?.name ?: "JDK_IMAGE", artifact?.entry?.path?.toString(), artifact?.sha256,
            artifact?.entry?.component, artifact?.entry?.role, entry.jdkPath?.let { Runtime.version().toString() })
    }
}
