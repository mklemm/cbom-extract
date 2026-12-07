package net.codesup.cbom.gradle

import net.codesup.cbom.cache.CacheMode
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.provider.MapProperty

/** Configuration shared by local generation and explicit upload (only the output path is shared). */
abstract class CbomExtension {
    abstract val outputFile: RegularFileProperty
    abstract val cacheDirectory: DirectoryProperty
    abstract val cacheEnabled: Property<Boolean>
    abstract val cacheMode: Property<CacheMode>
    abstract val targetJavaRelease: Property<Int>
    abstract val includeJdk: Property<Boolean>
    abstract val additionalApiDependencies: ListProperty<String>
    abstract val additionalApiJars: ConfigurableFileCollection
    /** Explicitly supplied server/runtime-provided binaries, not all compile-only dependencies. */
    abstract val providedArtifacts: ConfigurableFileCollection
    abstract val implementationArtifacts: ConfigurableFileCollection
    abstract val implementationPackagePrefixes: ListProperty<String>
    abstract val traceJdkBodies: Property<Boolean>
    abstract val maxTraceDepth: Property<Int>
    abstract val maxTraceMethods: Property<Int>
    abstract val interprocedural: Property<Boolean>
    abstract val entryPoints: ListProperty<String>
    abstract val interproceduralMaxDepth: Property<Int>
    abstract val interproceduralMaxRecursiveVisits: Property<Int>
    abstract val interproceduralMaxDispatchTargets: Property<Int>
    abstract val resolveConfiguration: Property<Boolean>
    abstract val analysisSystemProperties: MapProperty<String, String>
}
