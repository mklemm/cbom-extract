package net.codesup.cbom.rules

import net.codesup.cbom.analysis.*

/** Construct an allowlist from the same exact signatures used by a rule pack. */
class RuleMetadataBuilder {
    private val values = linkedMapOf<ArgumentKey, MutableSet<MetadataValue>>()
    private val arrays = mutableSetOf<ArgumentKey>()

    fun texts(method: MethodSignature, index: Int, identifiers: Iterable<String>, array: Boolean = false) {
        val key = ArgumentKey(method, index)
        values.getOrPut(key, ::linkedSetOf).addAll(identifiers.map(MetadataValue::Text))
        if (array) arrays += key
    }

    fun symbols(method: MethodSignature, index: Int, fields: Iterable<FieldSignature>) {
        values.getOrPut(ArgumentKey(method, index), ::linkedSetOf).addAll(fields.map(MetadataValue::Symbol))
    }

    fun integers(method: MethodSignature, index: Int, permitted: Iterable<Int>) {
        values.getOrPut(ArgumentKey(method, index), ::linkedSetOf).addAll(permitted.map(MetadataValue::Integer))
    }

    fun build() = MetadataAllowlist.of(values, arrayTextKeys = arrays)
}

fun metadataRules(configure: RuleMetadataBuilder.() -> Unit) = RuleMetadataBuilder().apply(configure).build()

fun apiSymbol(owner: String, name: String, fieldType: String = owner) = FieldSignature(owner, name, "L$fieldType;")
