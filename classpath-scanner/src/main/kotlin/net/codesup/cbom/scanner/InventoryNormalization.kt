package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.PhysicalCallSite
import net.codesup.cbom.model.*
import net.codesup.cbom.rules.CryptoKnowledgeBase

/** Adapt binary discovery evidence to the library-independent normalized inventory model. */
internal fun normalizeInventory(result: ScanResult, knowledgeBase: CryptoKnowledgeBase): CryptoInventory {
    val entryPoints = result.implementationTrace.entryPoints.associateBy { it.occurrence }
    val roots = linkedMapOf<CallOccurrence, CryptoOccurrence>()
    for (occurrence in result.occurrences) {
        val source = CryptoOccurrence(occurrence.artifact.provenance(), occurrence.classEntry, occurrence.invocation,
            OccurrenceOrigin.CLIENT_REFERENCE, dispatch = entryPoints[occurrence]?.destination?.dispatch?.evidence())
        roots[occurrence] = source.copy(clientEntryPointIds = setOf(source.id))
    }

    // Trace a shared graph once per distinct root destination. Only edges actually linked to
    // at least one client root are eligible; mere presence in a provider cannot add a finding.
    val rootGroups = entryPoints.values.mapNotNull { entry ->
        val root = roots[entry.occurrence] ?: return@mapNotNull null
        entry.destination.method?.let { it to root.id }
    }.groupBy({ it.first }, { it.second })
    val outgoing = result.implementationTrace.edges.groupBy { it.caller }
    val linkedEdges = linkedMapOf<TraceEdge, MutableSet<String>>()
    for ((start, clientIds) in rootGroups) {
        val visited = mutableSetOf<ImplementationMethod>()
        val queue = ArrayDeque<ImplementationMethod>().apply { add(start) }
        while (queue.isNotEmpty()) {
            val method = queue.removeFirst()
            if (!visited.add(method)) continue
            for (edge in outgoing[method].orEmpty()) {
                if (edge.invocation.match.targets.isNotEmpty()) linkedEdges.getOrPut(edge) { linkedSetOf() }.addAll(clientIds)
                edge.destination.method?.let(queue::addLast)
            }
        }
    }
    val implementation = linkedEdges.map { (edge, clientIds) ->
        val provenance = edge.caller.artifact?.provenance() ?: ArtifactProvenance("JDK_IMAGE", null, null,
            jdkRuntimeVersion = edge.caller.jdkRuntimeVersion)
        CryptoOccurrence(provenance, edge.caller.classEntry, edge.invocation, OccurrenceOrigin.REACHED_IMPLEMENTATION,
            clientIds.toSet(), edge.destination.dispatch.evidence())
    }
    val baseline = roots.values + implementation
    val clientBySite = roots.values.associateBy { PhysicalCallSite(it.invocation.caller, it.invocation.instructionIndex) }
    val baseBySite = baseline.associateBy { PhysicalCallSite(it.invocation.caller, it.invocation.instructionIndex) }
    val contextual = result.contextualCalls.mapNotNull { call ->
        val context = call.context ?: return@mapNotNull null
        val base = baseBySite[PhysicalCallSite(call.caller, call.instructionIndex)] ?: return@mapNotNull null
        val clientIds = if (base.origin == OccurrenceOrigin.CLIENT_REFERENCE) base.clientEntryPointIds else
            context.callSites.mapNotNull { clientBySite[it]?.id }.toSet().intersect(base.clientEntryPointIds)
        // Never introduce new provider roots, even if a contextual method body was inspected.
        if (clientIds.isEmpty()) return@mapNotNull null
        base.copy(invocation = call, clientEntryPointIds = clientIds)
    }
    return knowledgeBase.normalize(baseline + contextual)
}

private fun TraceDispatch.evidence() = DispatchEvidence.valueOf(name)
