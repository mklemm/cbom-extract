package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.*
import java.nio.file.Path

internal data class IndexedClass(
    val description: ClassDescription,
    val artifact: ScannedArtifact?,
    val classEntry: String,
    val targets: Set<String>,
    val jdkPath: Path? = null,
)

internal data class ResolvedMethod(val owner: IndexedClass, val description: MethodDescription)

/** Exact declared signatures, with conservative lookup of inherited declarations. */
internal class PublicApiIndex(private val definitions: Map<String, IndexedClass>) : ApiMatcher {
    private val byOwner = definitions.mapValues { (_, entry) ->
        entry.description.methods.associateBy { it.signature.name to it.signature.descriptor }
    }
    private val cache = mutableMapOf<Pair<MethodSignature, InvocationKind>, ResolvedMethod?>()
    private val allocatedCache = mutableMapOf<Triple<String, MethodSignature, InvocationKind>, ResolvedMethod?>()
    private val publiclyAccessibleClasses = definitions.keys.filterTo(HashSet(), ::isPublicClass)
    private val subtypes = buildMap<String, MutableSet<String>> {
        definitions.values.forEach { entry ->
            val type = entry.description
            for (parent in listOfNotNull(type.superName) + type.interfaces)
                getOrPut(parent) { linkedSetOf() }.add(type.name)
        }
    }

    override fun match(method: MethodSignature, kind: InvocationKind): ApiMatch? {
        val resolved = resolve(method, kind) ?: return null
        val entry = resolved.owner
        val declaration = resolved.description
        return if (entry.description.name in publiclyAccessibleClasses && declaration.isPublic && entry.targets.isNotEmpty())
            ApiMatch(declaration.signature, entry.targets, declaration.parameterNames) else null
    }

    /** Resolve declarations regardless of visibility; internal helper calls are traceable too. */
    fun resolve(method: MethodSignature, kind: InvocationKind): ResolvedMethod? {
        // Cache misses too; most calls in a production classpath are not crypto targets.
        val key = method to kind
        if (cache.containsKey(key)) return cache[key]
        val result = resolveDeclaration(method, kind)
        if (cache.size < 100_000) cache[key] = result
        return result
    }

    fun definition(owner: String): IndexedClass? = definitions[owner]

    /** Public virtual body selection is justified by a concrete NEW receiver, not by the
     * number of implementations currently found on the classpath. Unsupported access
     * rules, incomplete hierarchies and conflicting interface defaults remain opaque. */
    fun allocatedBody(receiver: String, invoked: MethodSignature, kind: InvocationKind): ResolvedMethod? {
        val key = Triple(receiver, invoked, kind)
        if (allocatedCache.containsKey(key)) return allocatedCache[key]
        val result = resolveAllocatedBody(receiver, invoked, kind)
        if (allocatedCache.size < 100_000) allocatedCache[key] = result
        return result
    }

    private fun resolveAllocatedBody(receiver: String, invoked: MethodSignature, kind: InvocationKind): ResolvedMethod? {
        if (kind !in setOf(InvocationKind.VIRTUAL, InvocationKind.INTERFACE)) return null
        val declaration = resolve(invoked, kind)?.description ?: return null
        if (!declaration.isPublic || declaration.isPrivate || !isSubtype(receiver, invoked.owner)) return null
        val signature = invoked.name to invoked.descriptor
        val parents = ArrayDeque<String>()
        val visited = mutableSetOf<String>()
        var type: String? = receiver
        while (type != null && visited.add(type) && visited.size <= 256) {
            val entry = definitions[type]
            if (entry == null) {
                if (type != "java/lang/Object") return null
                // The indexed JDK subset does not include Object. Avoid treating an
                // interface declaration of an Object method as a selected default body.
                if (invoked.name in setOf("equals", "hashCode", "toString", "getClass", "clone", "finalize", "wait", "notify", "notifyAll")) return null
                break
            }
            byOwner.getValue(type)[signature]?.let { method ->
                return ResolvedMethod(entry, method).takeIf { method.isPublic && !method.isPrivate && !method.isStatic && method.hasCode }
            }
            parents.addAll(entry.description.interfaces)
            type = entry.description.superName
        }
        if (visited.size > 256 || (type != null && type != "java/lang/Object" && type in visited)) return null
        val candidates = linkedMapOf<String, ResolvedMethod>()
        val interfaces = mutableSetOf<String>()
        while (parents.isNotEmpty()) {
            val name = parents.removeFirst()
            if (!interfaces.add(name)) continue
            if (interfaces.size > 256) return null
            val entry = definitions[name] ?: return null
            val method = byOwner.getValue(name)[signature]
            if (method != null && method.isPublic && !method.isStatic && !method.isPrivate) candidates[name] = ResolvedMethod(entry, method)
            parents.addAll(entry.description.interfaces)
        }
        val mostSpecific = candidates.keys.filter { candidate -> candidates.keys.none { other -> other != candidate && isSubtype(other, candidate) } }
        return mostSpecific.singleOrNull()?.let(candidates::get)?.takeIf { it.description.hasCode }
    }

    /** Overapproximate a backwards root-selection slice only. NEVER use this list as
     * evidence of a resolved runtime target, even when it contains a single method. */
    fun potentialBodies(invoked: MethodSignature, kind: InvocationKind, limit: Int,
                        eligible: (ResolvedMethod) -> Boolean): Pair<List<ResolvedMethod>, Boolean> {
        if (kind !in setOf(InvocationKind.VIRTUAL, InvocationKind.INTERFACE) || resolve(invoked, kind)?.description?.isPublic != true)
            return emptyList<ResolvedMethod>() to false
        val queue = ArrayDeque(listOf(invoked.owner))
        val visited = mutableSetOf<String>()
        val targets = linkedMapOf<MethodSignature, ResolvedMethod>()
        while (queue.isNotEmpty()) {
            val type = queue.removeFirst()
            if (!visited.add(type)) continue
            if (visited.size > 1024) return targets.values.toList() to true
            allocatedBody(type, invoked, kind)?.takeIf(eligible)?.let { target ->
                targets[target.description.signature] = target
                if (targets.size > limit) return targets.values.take(limit) to true
            }
            val descendants = subtypes[type].orEmpty().filterNot(visited::contains)
            if (queue.size + descendants.size > 2048) return targets.values.toList() to true
            descendants.sorted().forEach(queue::addLast)
        }
        return targets.values.toList() to false
    }

    private fun isSubtype(type: String, ancestor: String): Boolean {
        val queue = ArrayDeque(listOf(type))
        val seen = mutableSetOf<String>()
        while (queue.isNotEmpty()) {
            val next = queue.removeFirst()
            if (next == ancestor) return true
            if (!seen.add(next)) continue
            if (seen.size > 256) return false
            val entry = definitions[next]?.description ?: continue
            listOfNotNull(entry.superName).forEach(queue::addLast)
            entry.interfaces.forEach(queue::addLast)
        }
        return false
    }

    private fun resolveDeclaration(method: MethodSignature, kind: InvocationKind): ResolvedMethod? {
        val visited = mutableSetOf<String>()
        var owner: String? = method.owner
        val interfaces = ArrayDeque<String>()
        val signature = method.name to method.descriptor
        // Constructors are never inherited. Search the class chain before interfaces;
        // do not infer virtual dispatch to possible implementations.
        while (owner != null && visited.add(owner)) {
            val entry = definitions[owner] ?: break
            val declaration = byOwner.getValue(owner)[signature]
            if (declaration != null) {
                return resolveDeclaration(entry, declaration, kind)
            }
            if (method.name == "<init>" || method.name == "<clinit>") return null
            if (kind != InvocationKind.STATIC) interfaces.addAll(entry.description.interfaces)
            owner = entry.description.superName
        }

        // Follow inherited interface declarations. Do not select an arbitrary API when
        // independent interfaces declare the same signature; this is not a full JVM resolver.
        val candidates = linkedMapOf<String, MethodDescription>()
        while (interfaces.isNotEmpty()) {
            val name = interfaces.removeFirst()
            if (!visited.add(name)) continue
            val entry = definitions[name] ?: continue
            val declaration = byOwner.getValue(name)[signature]
            if (declaration != null && !declaration.isStatic) candidates[name] = declaration
            else interfaces.addAll(entry.description.interfaces)
        }
        val candidate = candidates.entries.singleOrNull() ?: return null
        return resolveDeclaration(definitions.getValue(candidate.key), candidate.value, kind)
    }

    private fun resolveDeclaration(entry: IndexedClass, declaration: MethodDescription, kind: InvocationKind): ResolvedMethod? {
        val staticMatches = declaration.isStatic == (kind == InvocationKind.STATIC)
        return if (staticMatches) ResolvedMethod(entry, declaration) else null
    }

    private fun isPublicClass(name: String): Boolean {
        var current: String? = name
        val visited = mutableSetOf<String>()
        while (current != null) {
            if (!visited.add(current)) return false
            val info = definitions[current]?.description ?: return false
            if (!info.isPublic) return false
            current = info.enclosingClassName
        }
        return true
    }
}
