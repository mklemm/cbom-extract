package net.codesup.cbom.scanner

import net.codesup.cbom.analysis.*
import net.codesup.cbom.bytecode.AsmBytecodeAnalyzer
import net.codesup.cbom.cache.*
import net.codesup.cbom.model.CryptoInventory
import net.codesup.cbom.rules.CryptoKnowledgeBase

/** Discover client references and trace only the implementation declarations reached from them. */
class ClasspathScanner(
    private val analyzer: BytecodeAnalyzer = AsmBytecodeAnalyzer(),
    private val maxClassBytes: Int = 16 * 1024 * 1024,
    private val knowledgeBase: CryptoKnowledgeBase = StandardCryptoKnowledgeBase.DEFAULT,
    private val cache: PersistentAnalysisCache? = null,
) {
    init {
        require(maxClassBytes in 1 until Int.MAX_VALUE)
    }

    fun scan(
        classpath: Classpath,
        targets: List<ApiTarget> = (ApiTarget.DEFAULTS + classpath.entries.filter { entry ->
            entry.component?.let(knowledgeBase::identifies) == true && entry.path.fileName.toString().endsWith(".jar", ignoreCase = true)
        }.map { ApiTarget.Jar(it.path) }).distinct(),
        additionalMetadata: MetadataAllowlist = MetadataAllowlist.EMPTY,
        analysisBoundary: AnalysisBoundary = AnalysisBoundary(),
        cacheMode: CacheMode = CacheMode.READ_WRITE,
        configuration: ConfigurationInputs = ConfigurationInputs.DISABLED,
    ): ScanResult {
        val diagnostics = linkedSetOf<ScanDiagnostic>()
        var diagnosticEvents = 0L
        val report: (ScanDiagnostic) -> Unit = { diagnosticEvents++; diagnostics.add(it) }
        val reader = ArtifactReader(classpath.targetJavaRelease, maxClassBytes)
        val artifacts = classpath.entries.mapNotNull { reader.identify(it, report) }
        val identificationDiagnostics = diagnostics.toList()
        val session = cache?.session(cacheMode)
        val fingerprints = if (session?.enabled == true)
            CacheFingerprints.create(analyzer, classpath.targetJavaRelease, maxClassBytes) else null
        if (session?.enabled == true && fingerprints == null) session.disable("Analyzer or engine identity unavailable")
        val definitions = linkedMapOf<String, IndexedClass>()
        val classLocations = mutableMapOf<Pair<ScannedArtifact, String>, String>()
        val artifactTargets = resolveJarTargets(targets, artifacts, report)
        val inferredTargetArtifacts = artifactTargets.keys.toMutableSet()

        if (ApiTarget.JdkCrypto in targets) {
            if (classpath.targetJavaRelease != Runtime.version().feature()) {
                report(ScanDiagnostic(DiagnosticCode.JDK_RELEASE_MISMATCH, "jrt:/",
                    "JDK API signatures are from the scanner JDK (${Runtime.version().feature()}), not target release ${classpath.targetJavaRelease}"))
            }
            JdkPublicApi.index(analyzer, report).forEach { definitions.putIfAbsent(it.description.name, it) }
        }

        // First pass: class declarations for signature/visibility/hierarchy lookup. Retain metadata,
        // not class bytes, so memory consumption is not proportional to decompressed JAR sizes.
        for (artifact in artifacts) {
            val key = fingerprints?.index(artifact)
            val indexed = key?.let { session?.read(it, ArtifactIndexRecord.serializer()) { record ->
                CacheValidation.index(record, artifact)
            } } ?: run {
                val before = diagnosticEvents
                val classes = mutableListOf<IndexedClassRecord>()
                reader.visit(artifact, report) { classEntry, bytes ->
                    val info = try {
                        analyzer.describe(bytes)
                    } catch (_: RuntimeException) {
                        report(ScanDiagnostic(DiagnosticCode.CLASS_PARSE_FAILED, location(artifact, classEntry),
                            "Could not parse class declaration (malformed or unsupported class file)"))
                        return@visit
                    }
                    classes += IndexedClassRecord(classEntry, info)
                }
                ArtifactIndexRecord(classes).also { record ->
                    if (key != null) session?.stage(key, ArtifactIndexRecord.serializer(), record,
                        complete = before == diagnosticEvents && CacheValidation.index(record, artifact))
                }
            }
            for ((classEntry, info) in indexed.classes) {
                val classTargets = artifactTargets[artifact].orEmpty().toMutableSet()
                if (ApiTarget.BouncyCastle in targets && info.name.startsWith("org/bouncycastle/")) classTargets += "bouncy-castle"
                if (classTargets.isNotEmpty()) inferredTargetArtifacts += artifact
                val entry = IndexedClass(info, artifact, classEntry, classTargets)
                val previous = definitions.putIfAbsent(info.name, entry)
                classLocations[artifact to classEntry] = info.name
                if (previous != null) {
                    report(ScanDiagnostic(DiagnosticCode.SHADOWED_CLASS, location(artifact, classEntry),
                        "Class ${info.name} is shadowed by ${previous.artifact?.entry?.path ?: "JDK"}!/${previous.classEntry}"))
                }
            }
        }

        val boundary = ImplementationBoundary(analysisBoundary, inferredTargetArtifacts)
        val boundarySummary = boundary.summarize(artifacts, definitions.values)
        val matcher = PublicApiIndex(definitions)
        val lookup = EffectiveClassBytecode(reader, matcher, report, configuration,
            if (configuration.active) ClasspathProperties(artifacts, classpath.targetJavaRelease, configuration.resourceDirectories) else null)
        val metadata = knowledgeBase.metadata + additionalMetadata
        // A missing/failing resolution input may recover later without changing its apparent
        // configuration. Do not reuse dependent evidence in that case.
        // Configuration snapshots may contain unapproved values, and class-directory hashes
        // intentionally omit resources. Never persist configuration-dependent evidence or
        // fingerprints of supplied system property values. Declaration indexes remain reusable.
        val scope = if (!configuration.active && diagnostics.all { it.code in setOf(DiagnosticCode.SHADOWED_CLASS, DiagnosticCode.JDK_RELEASE_MISMATCH) })
            fingerprints?.resolution(artifacts, targets, analysisBoundary, metadata, knowledgeBase) else null
        val occurrences = mutableListOf<CallOccurrence>()
        val callIndex = mutableListOf<MethodCallReference>()
        var callIndexFull = false
        // Only effective client classes are scan roots. Whole implementation artifacts are not
        // scanned at all in this pass; their declarations are available for the rooted trace below.
        for (artifact in boundarySummary.filter { it.clientClasses > 0 }.map { it.artifact }) {
            fun effectiveClass(entry: String): IndexedClass? {
                val name = classLocations[artifact to entry] ?: return null
                return definitions[name]?.takeIf { it.artifact == artifact && it.classEntry == entry && boundary.client(it) }
            }
            val key = scope?.let { CacheFingerprints.client(it, artifact) }
            val limit = analysisBoundary.interprocedural.maxIndexedCalls
            fun validRecord(data: ClientArtifactRecord): Boolean =
                data.invocations.all { (entry, call) ->
                    effectiveClass(entry)?.description?.name == call.caller.owner && call.methodEntryReachable != false &&
                        CacheValidation.invocation(call, matcher, metadata, false, matcher)
                } && data.callReferences.size <= limit && data.callReferences.all {
                    val owner = matcher.definition(it.site.caller.owner)
                    owner?.artifact == artifact && boundary.client(owner) && it.site.instructionIndex >= 0 &&
                        CacheValidation.methodExists(it.site.caller, matcher)
                } && (analysisBoundary.interprocedural.enabled || data.callReferences.isEmpty())
            val record = key?.let { session?.read(it, ClientArtifactRecord.serializer(), ::validRecord) } ?: run {
                val before = diagnosticEvents
                val invocations = mutableListOf<LocatedInvocation>()
                val referencesForArtifact = mutableListOf<MethodCallReference>()
                var localIndexFull = false
                reader.visit(artifact, report) { classEntry, bytes ->
                    if (effectiveClass(classEntry) == null) return@visit
                    if (analysisBoundary.interprocedural.enabled && analysisBoundary.interprocedural.entryPoints.isEmpty() && !localIndexFull) {
                        try {
                            val references = analyzer.callReferences(bytes)
                            val remaining = limit - referencesForArtifact.size
                            referencesForArtifact += references.take(remaining)
                            if (references.size > remaining) {
                                localIndexFull = true
                                report(ScanDiagnostic(DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE, "client-call-index",
                                    "Maximum contextual call-index size reached; baseline discovery retained"))
                            }
                        } catch (_: RuntimeException) {
                            report(ScanDiagnostic(DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE, location(artifact, classEntry),
                                "Could not index client helper calls"))
                        }
                    }
                    val result = try {
                        analyzer.scan(bytes, matcher, metadata, lookup, knowledgeBase.effects)
                    } catch (_: RuntimeException) {
                        report(ScanDiagnostic(DiagnosticCode.CLASS_PARSE_FAILED, location(artifact, classEntry),
                            "Could not inspect class instructions (malformed or unsupported class file)"))
                        return@visit
                    }
                    result.invocations.filter { it.methodEntryReachable != false }.forEach {
                        invocations += LocatedInvocation(classEntry, it)
                    }
                    result.failures.forEach { failure ->
                        report(ScanDiagnostic(DiagnosticCode.ANALYSIS_INCOMPLETE,
                            "${location(artifact, classEntry)}#${failure.method}", failure.reason))
                    }
                }
                ClientArtifactRecord(invocations, referencesForArtifact).also {
                    if (key != null) session?.stage(key, ClientArtifactRecord.serializer(), it,
                        complete = before == diagnosticEvents && validRecord(it))
                }
            }
            occurrences += record.invocations.map { CallOccurrence(artifact, it.classEntry, it.invocation, shadowed = false) }
            val remaining = limit - callIndex.size
            if (!callIndexFull) {
                callIndex += record.callReferences.take(remaining)
                if (record.callReferences.size > remaining) {
                    callIndexFull = true
                    report(ScanDiagnostic(DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE, "client-call-index",
                        "Maximum contextual call-index size reached; baseline discovery retained"))
                }
            }
        }
        val trace = ImplementationTracer(analyzer, lookup, matcher, boundary, analysisBoundary.trace, metadata,
            knowledgeBase.effects, report, session, scope) { diagnosticEvents }.trace(occurrences)
        val contextual = if (analysisBoundary.interprocedural.enabled) {
            val key = scope?.let { CacheFingerprints.contextual(it, occurrences, trace, callIndex) }
            val baselineComplete = diagnostics.all { it.code in setOf(DiagnosticCode.SHADOWED_CLASS, DiagnosticCode.JDK_RELEASE_MISMATCH) } &&
                trace.methods.none { it.status in setOf(TraceMethodStatus.INCOMPLETE, TraceMethodStatus.READ_FAILED,
                    TraceMethodStatus.DEPTH_LIMIT, TraceMethodStatus.METHOD_LIMIT) }
            val hit = if (baselineComplete && key != null) session?.read(key, ContextualAnalysisRecord.serializer()) { data ->
                data.invocations.all { CacheValidation.invocation(it, matcher, metadata, true, matcher) }
            } else null
            hit?.invocations ?: run {
                val before = diagnosticEvents
                val calls = try {
                    ContextualPropagation(analyzer, matcher, lookup, boundary, analysisBoundary.interprocedural, metadata,
                        knowledgeBase.effects, report).analyze(callIndex, occurrences, trace)
                } catch (_: RuntimeException) {
                    report(ScanDiagnostic(DiagnosticCode.CONTEXT_ANALYSIS_INCOMPLETE, "contextual-analysis",
                        "Contextual analysis failed; baseline discovery retained"))
                    emptyList()
                }
                if (key != null) session?.stage(key, ContextualAnalysisRecord.serializer(), ContextualAnalysisRecord(calls),
                    complete = baselineComplete && before == diagnosticEvents &&
                        calls.all { CacheValidation.invocation(it, matcher, metadata, true, matcher) })
                calls
            }
        } else emptyList()
        if (session?.needsSnapshotVerification == true) {
            val verificationDiagnostics = linkedSetOf<ScanDiagnostic>()
            val verified = classpath.entries.mapNotNull { reader.identify(it) { diagnostic -> verificationDiagnostics.add(diagnostic) } }
            if (verified != artifacts || verificationDiagnostics.toList() != identificationDiagnostics) {
                session.discard()
                val fresh = scan(classpath, targets, additionalMetadata, analysisBoundary, CacheMode.BYPASS, configuration)
                return fresh.copy(diagnostics = fresh.diagnostics + ScanDiagnostic(DiagnosticCode.CACHE_INPUT_CHANGED,
                    "classpath", "Classpath changed during scan; cache discarded and scan repeated without caching"),
                    cacheStatistics = session.statistics(snapshotChanged = true)
                        .copy(configurationDependentResultsBypassed = configuration.active))
            }
            session.commit()
        }
        val discovered = ScanResult(artifacts, occurrences, diagnostics.toList(), boundarySummary, trace, contextualCalls = contextual)
        return discovered.copy(cryptoInventory = normalize(discovered), cacheStatistics = session?.statistics()
            ?.copy(configurationDependentResultsBypassed = configuration.active))
    }

    /** Reclassify existing evidence. Newly allowlisted values require a rescan to be recovered. */
    fun normalize(result: ScanResult): CryptoInventory = normalizeInventory(result, knowledgeBase)

    /** Preferred entry point: use the dependency identification plan prepared by the build adapter. */
    fun scan(plan: ApiAnalysisPlan, additionalMetadata: MetadataAllowlist = MetadataAllowlist.EMPTY,
             cacheMode: CacheMode = CacheMode.READ_WRITE, configuration: ConfigurationInputs = ConfigurationInputs.DISABLED): ScanResult =
        scan(plan.classpath, plan.searchTargets, additionalMetadata,
            plan.boundary.copy(clientArtifacts = plan.searchScope.entries.mapTo(HashSet()) { it.path }), cacheMode, configuration)

    private fun resolveJarTargets(targets: List<ApiTarget>, artifacts: List<ScannedArtifact>,
                                  report: (ScanDiagnostic) -> Unit): Map<ScannedArtifact, Set<String>> {
        val result = mutableMapOf<ScannedArtifact, MutableSet<String>>()
        val jars = artifacts.filter { it.kind == ArtifactKind.JAR }
        for (target in targets.distinct()) {
            val label: String
            val selected: List<ScannedArtifact>
            when (target) {
                ApiTarget.JdkCrypto, ApiTarget.BouncyCastle -> continue
                is ApiTarget.Jar -> {
                    val path = target.path.toAbsolutePath().normalize()
                    label = "jar:$path"
                    selected = jars.filter { it.entry.path == path }
                }
                is ApiTarget.JarNamed -> {
                    label = "jar-name:${target.fileName}"
                    selected = jars.filter { it.entry.path.fileName.toString() == target.fileName }
                }
                is ApiTarget.Dependency -> {
                    label = "dependency:${target.group}:${target.name}${target.version?.let { ":$it" } ?: ""}"
                    selected = jars.filter { artifact ->
                        val component = artifact.entry.component
                        component != null && component.group == target.group && component.name == target.name &&
                            (target.version == null || component.version == target.version)
                    }
                }
            }
            if (selected.isEmpty()) report(ScanDiagnostic(DiagnosticCode.TARGET_NOT_FOUND, label, "No matching resolved JAR in supplied classpath"))
            else if (selected.size > 1) report(ScanDiagnostic(DiagnosticCode.AMBIGUOUS_TARGET, label, "Multiple matching JARs; select an exact path or version"))
            else result.getOrPut(selected.single()) { mutableSetOf() }.add(label)
        }
        return result
    }

    private fun location(artifact: ScannedArtifact, entry: String) = "${artifact.entry.path}!/$entry"
}
