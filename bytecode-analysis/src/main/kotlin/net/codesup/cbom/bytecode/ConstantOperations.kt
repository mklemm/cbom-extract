package net.codesup.cbom.bytecode

import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.Type
import org.objectweb.asm.tree.InvokeDynamicInsnNode
import org.objectweb.asm.tree.MethodInsnNode

/** Models a small, explicit set of JVM operations and pure JDK string/number methods. */
internal object ConstantOperations {
    fun unary(opcode: Int, operand: Constant): Constant? = when (opcode) {
        INEG -> operand.int()?.let { Constant.IntValue(-it) }
        LNEG -> operand.long()?.let { Constant.LongValue(-it) }
        FNEG -> operand.float()?.let { Constant.FloatValue(-it) }
        DNEG -> operand.double()?.let { Constant.DoubleValue(-it) }
        I2L -> operand.int()?.let { Constant.LongValue(it.toLong()) }
        I2F -> operand.int()?.let { Constant.FloatValue(it.toFloat()) }
        I2D -> operand.int()?.let { Constant.DoubleValue(it.toDouble()) }
        I2B -> operand.int()?.let { Constant.IntValue(it.toByte().toInt()) }
        I2C -> operand.int()?.let { Constant.IntValue(it.toChar().code) }
        I2S -> operand.int()?.let { Constant.IntValue(it.toShort().toInt()) }
        L2I -> operand.long()?.let { Constant.IntValue(it.toInt()) }
        L2F -> operand.long()?.let { Constant.FloatValue(it.toFloat()) }
        L2D -> operand.long()?.let { Constant.DoubleValue(it.toDouble()) }
        F2I -> operand.float()?.let { Constant.IntValue(it.toInt()) }
        F2L -> operand.float()?.let { Constant.LongValue(it.toLong()) }
        F2D -> operand.float()?.let { Constant.DoubleValue(it.toDouble()) }
        D2I -> operand.double()?.let { Constant.IntValue(it.toInt()) }
        D2L -> operand.double()?.let { Constant.LongValue(it.toLong()) }
        D2F -> operand.double()?.let { Constant.FloatValue(it.toFloat()) }
        NEWARRAY, ANEWARRAY -> operand.int()?.takeIf { it >= 0 }?.let(Constant::ArrayLength)
        ARRAYLENGTH -> (operand as? Constant.ArrayLength)?.let { Constant.IntValue(it.value) }
        else -> null
    }

    fun binary(opcode: Int, first: Constant, second: Constant): Constant? {
        if (first is Constant.IntValue && second is Constant.IntValue) {
            val a = first.value
            val b = second.value
            val result = when (opcode) {
                IADD -> a + b
                ISUB -> a - b
                IMUL -> a * b
                IDIV -> if (b == 0) return null else a / b
                IREM -> if (b == 0) return null else a % b
                IAND -> a and b
                IOR -> a or b
                IXOR -> a xor b
                ISHL -> a shl b
                ISHR -> a shr b
                IUSHR -> a ushr b
                else -> return null
            }
            return Constant.IntValue(result)
        }
        if (first is Constant.LongValue) {
            val a = first.value
            if (second is Constant.IntValue) {
                val b = second.value
                return Constant.LongValue(when (opcode) {
                    LSHL -> a shl b
                    LSHR -> a shr b
                    LUSHR -> a ushr b
                    else -> return null
                })
            }
            val b = second.long() ?: return null
            if (opcode == LCMP) return Constant.IntValue(a.compareTo(b))
            return Constant.LongValue(when (opcode) {
                LADD -> a + b
                LSUB -> a - b
                LMUL -> a * b
                LDIV -> if (b == 0L) return null else a / b
                LREM -> if (b == 0L) return null else a % b
                LAND -> a and b
                LOR -> a or b
                LXOR -> a xor b
                else -> return null
            })
        }
        if (first is Constant.FloatValue && second is Constant.FloatValue) {
            val a = first.value
            val b = second.value
            if (opcode == FCMPL || opcode == FCMPG) return Constant.IntValue(compare(a.toDouble(), b.toDouble(), opcode == FCMPG))
            return Constant.FloatValue(when (opcode) {
                FADD -> a + b; FSUB -> a - b; FMUL -> a * b; FDIV -> a / b; FREM -> a % b
                else -> return null
            })
        }
        if (first is Constant.DoubleValue && second is Constant.DoubleValue) {
            val a = first.value
            val b = second.value
            if (opcode == DCMPL || opcode == DCMPG) return Constant.IntValue(compare(a, b, opcode == DCMPG))
            return Constant.DoubleValue(when (opcode) {
                DADD -> a + b; DSUB -> a - b; DMUL -> a * b; DDIV -> a / b; DREM -> a % b
                else -> return null
            })
        }
        return null
    }

    private fun compare(a: Double, b: Double, greaterOnNaN: Boolean): Int = when {
        a.isNaN() || b.isNaN() -> if (greaterOnNaN) 1 else -1
        a > b -> 1
        a < b -> -1
        else -> 0
    }

    fun supports(method: MethodInsnNode): Boolean = methodKey(method) in pureMethods

    fun call(method: MethodInsnNode, values: List<Constant>): Constant? {
        if (!supports(method)) return null
        val first = values.firstOrNull() ?: return null
        return when (method.owner) {
            "java/lang/String" -> when (method.name) {
                "concat" -> Constant.string((first.text() ?: return null) + (values[1].text() ?: return null))
                "valueOf" -> render(first, Type.getArgumentTypes(method.desc).single())?.let(Constant::string)
                "toString" -> first.text()?.let(Constant::string)
                "length" -> first.text()?.let { Constant.IntValue(it.length) }
                "substring" -> {
                    val text = first.text() ?: return null
                    val start = values[1].int() ?: return null
                    val end = if (values.size == 3) values[2].int() ?: return null else text.length
                    if (start !in 0..end || end !in 0..text.length) null else Constant.string(text.substring(start, end))
                }
                else -> null
            }
            "java/lang/Integer" -> when (method.name) {
                "parseInt" -> first.text()?.takeIf(::asciiDecimal)?.toIntOrNull()?.let(Constant::IntValue)
                "toString" -> first.int()?.toString()?.let(Constant::string)
                else -> null
            }
            "java/lang/Long" -> when (method.name) {
                "parseLong" -> first.text()?.takeIf(::asciiDecimal)?.toLongOrNull()?.let(Constant::LongValue)
                "toString" -> first.long()?.toString()?.let(Constant::string)
                else -> null
            }
            else -> null
        }
    }

    fun supports(dynamic: InvokeDynamicInsnNode): Boolean =
        dynamic.bsm.tag == H_INVOKESTATIC && dynamic.bsm.owner == "java/lang/invoke/StringConcatFactory" &&
            dynamic.bsm.name in setOf("makeConcat", "makeConcatWithConstants") &&
            dynamic.bsm.desc == (if (dynamic.bsm.name == "makeConcat") CONCAT_BOOTSTRAP else CONCAT_WITH_CONSTANTS_BOOTSTRAP) &&
            Type.getReturnType(dynamic.desc).descriptor == "Ljava/lang/String;"

    private const val CONCAT_BOOTSTRAP = "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;"
    private const val CONCAT_WITH_CONSTANTS_BOOTSTRAP = "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;"

    /** Interpret javac's string concatenation recipe without invoking its bootstrap method. */
    fun concat(dynamic: InvokeDynamicInsnNode, values: List<Constant>): Constant? {
        if (!supports(dynamic)) return null
        val types = Type.getArgumentTypes(dynamic.desc)
        if (types.size != values.size) return null
        val args = values.mapIndexed { index, value -> render(value, types[index]) ?: return null }
        if (dynamic.bsm.name == "makeConcat") return if (dynamic.bsmArgs.isEmpty()) boundedJoin(args) else null
        val recipe = dynamic.bsmArgs.firstOrNull() as? String ?: return null
        if (recipe.length > Constant.MAX_STRING_LENGTH) return null
        var argIndex = 0
        var constantIndex = 1
        val result = StringBuilder()
        for (char in recipe) {
            val part = when (char) {
                '\u0001' -> args.getOrNull(argIndex++) ?: return null
                '\u0002' -> Constant.from(dynamic.bsmArgs.getOrNull(constantIndex++))?.let(::renderBootstrapConstant) ?: return null
                else -> char.toString()
            }
            if (result.length + part.length > Constant.MAX_STRING_LENGTH) return null
            result.append(part)
        }
        if (argIndex != args.size || constantIndex != dynamic.bsmArgs.size) return null
        return Constant.string(result.toString())
    }

    private fun boundedJoin(parts: List<String>): Constant? =
        if (parts.sumOf { it.length.toLong() } > Constant.MAX_STRING_LENGTH) null else Constant.string(parts.joinToString(""))

    private fun render(value: Constant, type: Type): String? = when (type.sort) {
        Type.BOOLEAN -> value.int()?.let { (it != 0).toString() }
        Type.CHAR -> value.int()?.toChar()?.toString()
        Type.BYTE, Type.SHORT, Type.INT -> value.int()?.toString()
        Type.LONG -> value.long()?.toString()
        Type.FLOAT -> value.float()?.toString()
        Type.DOUBLE -> value.double()?.toString()
        Type.OBJECT, Type.ARRAY -> if (value == Constant.NullValue) "null" else value.text()
        else -> null
    }

    fun appendFreshBuilder(method: MethodInsnNode, values: List<Constant>): Constant? {
        val builder = values.firstOrNull() as? Constant.FreshBuilder ?: return null
        val argument = values.getOrNull(1) ?: return null
        val text = render(argument, Type.getArgumentTypes(method.desc).single()) ?: return null
        if (builder.text.length + text.length > Constant.MAX_STRING_LENGTH) return null
        return Constant.FreshBuilder(builder.text + text)
    }

    private fun renderBootstrapConstant(value: Constant): String? = when (value) {
        is Constant.StringValue -> value.value
        is Constant.IntValue -> value.value.toString()
        is Constant.LongValue -> value.value.toString()
        is Constant.FloatValue -> value.value.toString()
        is Constant.DoubleValue -> value.value.toString()
        else -> null
    }

    private fun asciiDecimal(value: String): Boolean {
        val digits = if (value.startsWith("+") || value.startsWith("-")) value.drop(1) else value
        return digits.isNotEmpty() && digits.all { it in '0'..'9' }
    }

    private fun methodKey(method: MethodInsnNode) = "${method.opcode}:${method.owner}.${method.name}${method.desc}"
    private val pureMethods = buildSet {
        fun addStatic(owner: String, name: String, descriptor: String) = add("$INVOKESTATIC:$owner.$name$descriptor")
        fun addVirtual(name: String, descriptor: String) = add("$INVOKEVIRTUAL:java/lang/String.$name$descriptor")
        addVirtual("concat", "(Ljava/lang/String;)Ljava/lang/String;")
        addVirtual("toString", "()Ljava/lang/String;")
        addVirtual("length", "()I")
        addVirtual("substring", "(I)Ljava/lang/String;")
        addVirtual("substring", "(II)Ljava/lang/String;")
        for (type in listOf("Z", "C", "I", "J", "F", "D", "Ljava/lang/Object;"))
            addStatic("java/lang/String", "valueOf", "($type)Ljava/lang/String;")
        addStatic("java/lang/Integer", "parseInt", "(Ljava/lang/String;)I")
        addStatic("java/lang/Integer", "toString", "(I)Ljava/lang/String;")
        addStatic("java/lang/Long", "parseLong", "(Ljava/lang/String;)J")
        addStatic("java/lang/Long", "toString", "(J)Ljava/lang/String;")
    }

    private fun Constant.int() = (this as? Constant.IntValue)?.value
    private fun Constant.long() = (this as? Constant.LongValue)?.value
    private fun Constant.float() = (this as? Constant.FloatValue)?.value
    private fun Constant.double() = (this as? Constant.DoubleValue)?.value
    private fun Constant.text() = (this as? Constant.StringValue)?.value
}
