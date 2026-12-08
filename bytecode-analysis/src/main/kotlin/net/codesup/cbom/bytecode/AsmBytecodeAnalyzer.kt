package net.codesup.cbom.bytecode

import net.codesup.cbom.analysis.*
import org.objectweb.asm.ClassReader
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.*
import org.objectweb.asm.tree.analysis.AnalyzerException
import org.objectweb.asm.tree.analysis.Frame

/** Reads class files only: no reflection, class loading, or evaluation of user code. */
class AsmBytecodeAnalyzer : BytecodeAnalyzer {
    override val cacheIdentity: String = "asm-analysis-v3"
    override fun callReferences(bytes: ByteArray): List<MethodCallReference> {
        val node = ClassNode()
        ClassReader(bytes).accept(node, ClassReader.SKIP_DEBUG or ClassReader.SKIP_FRAMES)
        return node.methods.flatMap { method ->
            val caller = MethodSignature(node.name, method.name, method.desc)
            val instructions = method.instructions.toArray()
            val positions = locations(instructions)
            instructions.mapIndexedNotNull { index, insn ->
                val call = insn as? MethodInsnNode ?: return@mapIndexedNotNull null
                MethodCallReference(PhysicalCallSite(caller, positions[index].first), MethodSignature(call.owner, call.name, call.desc), kind(call.opcode))
            }
        }
    }

    override fun analyzeContexts(request: ContextualAnalysisRequest): BytecodeAnalysisResult =
        ContextualAnalyzer(this, request).analyze()
    override fun describe(bytes: ByteArray): ClassDescription {
        val node = ClassNode()
        // Keep MethodParameters while avoiding method bodies during declaration indexing.
        ClassReader(bytes).accept(node, ClassReader.SKIP_CODE or ClassReader.SKIP_FRAMES)
        // A nested class's own InnerClasses entry carries the Java-level visibility flags.
        val innerClass = node.innerClasses.firstOrNull { it.name == node.name }
        val access = innerClass?.access ?: node.access
        return ClassDescription(
            node.name, access and Opcodes.ACC_PUBLIC != 0, node.superName, node.interfaces.toList(),
            node.methods.map {
                MethodDescription(MethodSignature(node.name, it.name, it.desc),
                    it.access and Opcodes.ACC_PUBLIC != 0, it.access and Opcodes.ACC_STATIC != 0,
                    hasCode = it.access and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_NATIVE) == 0,
                    isFinal = it.access and Opcodes.ACC_FINAL != 0,
                    isPrivate = it.access and Opcodes.ACC_PRIVATE != 0,
                    parameterNames = MethodDebugInfo(MethodSignature(node.name, it.name, it.desc), it).parameterNames)
            },
            innerClass?.outerName,
            node.access and Opcodes.ACC_FINAL != 0,
        )
    }

    override fun scan(bytes: ByteArray, matcher: ApiMatcher, metadata: MetadataAllowlist,
                      lookup: ClassBytecodeLookup, effects: CallEffectLookup): BytecodeAnalysisResult =
        scanSelected(bytes, null, matcher, metadata, lookup, effects)

    override fun scanMethod(bytes: ByteArray, method: MethodSignature, matcher: ApiMatcher,
                            metadata: MetadataAllowlist, lookup: ClassBytecodeLookup, effects: CallEffectLookup): BytecodeAnalysisResult =
        scanSelected(bytes, method, matcher, metadata, lookup, effects)

    private fun scanSelected(bytes: ByteArray, selected: MethodSignature?, matcher: ApiMatcher,
                             metadata: MetadataAllowlist, lookup: ClassBytecodeLookup, effects: CallEffectLookup): BytecodeAnalysisResult {
        val node = if (selected == null) ClassNode() else object : ClassNode(Opcodes.ASM9) {
            override fun visitMethod(access: Int, name: String, descriptor: String, signature: String?,
                                     exceptions: Array<out String>?): MethodVisitor? =
                if (name == selected.name && descriptor == selected.descriptor)
                    super.visitMethod(access, name, descriptor, signature, exceptions) else null
        }
        ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES)
        require(selected == null || node.name == selected.owner && node.methods.size == 1) {
            "Selected method declaration not present"
        }
        val invocations = mutableListOf<Invocation>()
        val failures = mutableListOf<AnalysisFailure>()
        val environment = BytecodeEnvironment(node.name, bytes, lookup)
        for (method in node.methods) {
            val caller = MethodSignature(node.name, method.name, method.desc)
            val instructions = method.instructions.toArray()
            val matches = matchedCalls(instructions, matcher)
            if (matches.isEmpty()) continue
            val callEffects = callEffects(instructions, matches, effects)
            val locations = locations(instructions)
            var flowAnalyzer: FlowAnalyzer? = null

            // Propagate bounded constant sets and their provenance through stack/local operations,
            // explicitly model pure operations, and resolve fields without evaluating application code.
            // Avoid expensive frame propagation in very large methods; references remain visible.
            val frames = if (instructions.size > MAX_ANALYSIS_INSTRUCTIONS ||
                instructions.size.toLong() * (method.maxLocals + method.maxStack + 1L) > MAX_FRAME_CELLS) {
                failures.add(AnalysisFailure(caller, "Parameter analysis budget exceeded"))
                null
            } else try {
                val debug = MethodDebugInfo(caller, method)
                val fields: (FieldSignature) -> FieldKnowledge = { environment.field(it, allowInitializer = caller.name != "<clinit>") }
                val propertyReads = PropertiesFlow.prepare(method, debug, fields, lookup, callEffects)
                val interpreter = ConstantInterpreter(debug, fields, FreshStringBuilders(method), callEffects,
                    configuration = lookup, propertiesReads = propertyReads, effectLookup = effects)
                val graph = FlowAnalyzer(interpreter).apply { setComputeLimits(64 * 1024 * 1024, 2_000_000L) }
                flowAnalyzer = graph
                graph.analyze(node.name, method)
            } catch (_: AnalyzerException) {
                failures.add(AnalysisFailure(caller, "Operand stack analysis failed"))
                null
            } catch (_: RuntimeException) {
                failures.add(AnalysisFailure(caller, "Operand stack analysis failed"))
                null
            }
            val receiverFlow = if (frames == null) null else try {
                val flow = ReceiverFlow(caller, instructions, locations, frames, requireNotNull(flowAnalyzer), callEffects)
                if (flow.analyze()) flow else {
                    failures.add(AnalysisFailure(caller, "Receiver state analysis budget exceeded"))
                    null
                }
            } catch (_: RuntimeException) {
                failures.add(AnalysisFailure(caller, "Receiver state analysis failed"))
                null
            }

            invocations += materialize(caller, node.sourceFile, matches, locations, frames, receiverFlow, environment, metadata)
        }
        return BytecodeAnalysisResult(invocations, failures)
    }

    internal fun matchedCalls(instructions: Array<AbstractInsnNode>, matcher: ApiMatcher) =
        instructions.mapIndexedNotNull { index, instruction ->
            val call = instruction as? MethodInsnNode ?: return@mapIndexedNotNull null
            val signature = MethodSignature(call.owner, call.name, call.desc)
            val kind = kind(call.opcode)
            matcher.match(signature, kind)?.let { MatchedCall(index, signature, kind, it,
                InlineStringArray.before(instructions, index, signature.descriptor)) }
        }

    internal fun callEffects(instructions: Array<AbstractInsnNode>, matches: List<MatchedCall>, effects: CallEffectLookup): Map<AbstractInsnNode, CallEffect> {
        val byIndex = matches.associateBy { it.nodeIndex }
        return buildMap {
            instructions.forEachIndexed { index, instruction ->
                val call = instruction as? MethodInsnNode ?: return@forEachIndexed
                val signature = MethodSignature(call.owner, call.name, call.desc)
                val matched = byIndex[index]
                val effect = matched?.let { effects.effect(signature, it.kind, it.match) }
                    ?.takeUnless { it == CallEffect.UNKNOWN } ?: effects.auxiliaryEffect(signature)
                if (effect == CallEffect.UNKNOWN) return@forEachIndexed
                val returnType = Type.getReturnType(call.desc)
                val validResult = effect.resultKind == null || returnType.sort in setOf(Type.OBJECT, Type.ARRAY)
                val arguments = Type.getArgumentTypes(call.desc)
                val inputs = effect.resultProvenance
                val validInputs = inputs == null || ((!inputs.receiver || kind(call.opcode) != InvocationKind.STATIC) &&
                    inputs.arguments.all { arguments.getOrNull(it)?.sort in setOf(Type.OBJECT, Type.ARRAY) } &&
                    inputs.orderedArguments.all { arguments.getOrNull(it)?.descriptor == "Ljava/util/List;" })
                val validCapture = effect.capturedArguments.all { arguments.getOrNull(it)?.sort in setOf(Type.OBJECT, Type.ARRAY) }
                if (validResult && validInputs && validCapture) put(instruction, effect)
            }
        }
    }

    internal fun materialize(caller: MethodSignature, sourceFile: String?, matches: List<MatchedCall>,
                             locations: Array<Pair<Int, Int?>>, frames: Array<Frame<PropagatedValue>?>?,
                             receiverFlow: ReceiverFlow?, environment: BytecodeEnvironment, metadata: MetadataAllowlist,
                             context: AnalysisContext? = null): List<Invocation> = matches.map { call ->
        val location = locations[call.nodeIndex]
        val args = Type.getArgumentTypes(call.signature.descriptor)
        val frame = frames?.getOrNull(call.nodeIndex)
        val names = environment.parameterNames(call.match)
        Invocation(caller, location.first, sourceFile, location.second,
            call.signature, call.kind, call.match.copy(parameterNames = names), args.mapIndexed { index, type ->
                argument(frame, args.size, index, type.descriptor, names.getOrNull(index), call, metadata, receiverFlow,
                    caller, locations, context)
            }, methodEntryReachable = frames?.let { frame != null },
            receiverState = if (call.kind != InvocationKind.STATIC) receiverFlow?.receiver(call.nodeIndex, args.size) else null,
            producedObject = receiverFlow?.produced(call.nodeIndex), context = context)
    }

    private fun argument(frame: Frame<PropagatedValue>?, argCount: Int, index: Int, descriptor: String,
                         name: FormalParameterName?, call: MatchedCall, metadata: MetadataAllowlist,
                         receiverFlow: ReceiverFlow?, caller: MethodSignature, locations: Array<Pair<Int, Int?>>,
                         context: AnalysisContext?): InvocationArgument {
        // ASM frames store category-2 values as one stack value. Arguments occupy the top N values.
        val slot = (frame?.stackSize ?: 0) - argCount + index
        val value = if (frame == null || slot < 0 || slot >= frame.stackSize) null else frame.getStack(slot)
        val inline = call.inlineStringArray?.takeIf { frame != null && index == argCount - 1 && descriptor == "[Ljava/lang/String;" &&
            metadata.allowsTextList(call.match.declaration, index) }
        val inlineValue = inline?.let { MetadataValue.TextList(it.map { literal -> literal.text }) }
        val evidence = if (inlineValue != null) {
            if (metadata.permits(call.match.declaration, index, inlineValue)) ArgumentEvidence.Known(inlineValue)
            else ArgumentEvidence.NotDisclosed
        } else evidence(value, call.match.declaration, index, metadata)
        val approved = when (evidence) {
            is ArgumentEvidence.Known -> setOf(evidence.value)
            is ArgumentEvidence.Alternatives -> evidence.values
            is ArgumentEvidence.Conditional -> evidence.values
            is ArgumentEvidence.Partial -> evidence.values
            else -> emptySet()
        }
        val labels = approved.mapNotNull { literal -> metadata.label(call.match.declaration, index, literal)?.let { literal to it } }.toMap()
        val inlineOrigins = inline.orEmpty().map { literal ->
            val position = locations[literal.nodeIndex].first
            ArgumentOrigin.Literal(position, context?.let { ContextualCallSite(PhysicalCallSite(caller, position), it) })
        }
        val symbols = approved.filterIsInstance<MetadataValue.Symbol>().mapTo(HashSet()) { it.field }
        val origins = value?.origins?.entries.orEmpty().mapTo(linkedSetOf()) { origin ->
            if (origin is ArgumentOrigin.Field && origin.signature in symbols) origin.copy(kind = FieldOriginKind.SYMBOLIC_REFERENCE) else origin
        }
        return InvocationArgument(index, descriptor, evidence, name, origins + inlineOrigins,
            value?.origins?.truncated ?: false, labels, receiverFlow?.snapshot(call.nodeIndex, value),
            receiverFlow?.orderedSnapshot(call.nodeIndex, index, value))
    }

    private fun evidence(value: PropagatedValue?, method: MethodSignature, index: Int,
                         metadata: MetadataAllowlist): ArgumentEvidence {
        if (value == null) return ArgumentEvidence.Unknown
        val candidates = value.constants ?: value.dispatchCandidates ?: return ArgumentEvidence.Unknown
        // Array contents are never analyzed; a length is only meaningful after ARRAYLENGTH.
        if (candidates.isEmpty() || candidates.any { it is Constant.ArrayLength || it == Constant.NullValue }) return ArgumentEvidence.Unknown
        val literals = candidates.map { it.metadata() ?: return ArgumentEvidence.NotDisclosed }.toSet()
        if (literals.any { !metadata.permits(method, index, it) })
            return if (literals.all { it is MetadataValue.Symbol }) ArgumentEvidence.Unknown else ArgumentEvidence.NotDisclosed
        return if (value.configurationDependent) ArgumentEvidence.Conditional(literals)
        else if (value.constants == null && value.dispatchCandidates != null) ArgumentEvidence.Partial(literals)
        else if (literals.size == 1) ArgumentEvidence.Known(literals.single()) else ArgumentEvidence.Alternatives(literals)
    }

    internal fun locations(instructions: Array<AbstractInsnNode>): Array<Pair<Int, Int?>> {
        var index = 0
        var line: Int? = null
        return Array(instructions.size) { i ->
            val instruction = instructions[i]
            if (instruction is LineNumberNode) line = instruction.line
            val location = index to line
            if (instruction.opcode >= 0) index++
            location
        }
    }

    internal fun kind(opcode: Int) = when (opcode) {
        Opcodes.INVOKESTATIC -> InvocationKind.STATIC
        Opcodes.INVOKEVIRTUAL -> InvocationKind.VIRTUAL
        Opcodes.INVOKEINTERFACE -> InvocationKind.INTERFACE
        Opcodes.INVOKESPECIAL -> InvocationKind.SPECIAL
        else -> error("Unsupported invocation opcode")
    }

    internal data class MatchedCall(val nodeIndex: Int, val signature: MethodSignature,
                                   val kind: InvocationKind, val match: ApiMatch,
                                   val inlineStringArray: List<InlineStringArray.Literal>? = null)

    companion object {
        private const val MAX_ANALYSIS_INSTRUCTIONS = 20_000
        private const val MAX_FRAME_CELLS = 2_000_000L
    }
}
