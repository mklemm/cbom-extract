package net.codesup.cbom.gradle

import net.codesup.cbom.cache.CacheMode
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.plugins.JavaPlugin
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.tasks.SourceSet
import org.gradle.api.tasks.SourceSetContainer
import org.gradle.api.tasks.compile.JavaCompile

class CbomGradlePlugin : Plugin<Project> {
    override fun apply(project: Project) {
        val extension = project.extensions.create("cbom", CbomExtension::class.java).apply {
            outputFile.convention(project.layout.buildDirectory.file("reports/cbom.json"))
            cacheDirectory.convention(project.layout.buildDirectory.dir("cbom-cache"))
            cacheEnabled.convention(true)
            cacheMode.convention(CacheMode.READ_WRITE)
            targetJavaRelease.convention(Runtime.version().feature())
            includeJdk.convention(true)
            additionalApiDependencies.convention(emptyList())
            implementationPackagePrefixes.convention(emptyList())
            traceJdkBodies.convention(true)
            maxTraceDepth.convention(24)
            maxTraceMethods.convention(2_000)
            interprocedural.convention(false)
            entryPoints.convention(emptyList())
            interproceduralMaxDepth.convention(6)
            interproceduralMaxRecursiveVisits.convention(4)
            interproceduralMaxDispatchTargets.convention(8)
            resolveConfiguration.convention(false)
            analysisSystemProperties.convention(emptyMap())
        }
        project.tasks.register("uploadCbom", UploadCbomTask::class.java) {
            it.group = "cbom"
            it.description = "Upload an existing validated CBOM to Mnemosyne (explicit opt-in)"
            it.inputFile.set(extension.outputFile)
            it.baseDirectory.set(project.layout.projectDirectory)
        }
        // Java plugin is also applied by Kotlin/JVM. Do not assume Android or non-JVM projects.
        project.plugins.withType(JavaPlugin::class.java) {
            val sourceSets = project.extensions.getByType(SourceSetContainer::class.java)
            val main = sourceSets.named(SourceSet.MAIN_SOURCE_SET_NAME)
            val configuration = project.configurations.getByName(main.get().runtimeClasspathConfigurationName)
            val incoming = configuration.incoming
            val snapshot = incoming.resolutionResult.rootComponent.zip(incoming.artifacts.resolvedArtifacts, ResolvedRuntime::snapshot)
            val generate = project.tasks.register("generateCbom", GenerateCbomTask::class.java) { task ->
                task.group = "cbom"
                task.description = "Generate a validated CBOM from compiled main output and the resolved runtime classpath"
                task.dependsOn(main.get().classesTaskName)
                task.mainClasses.from(main.map { it.output.classesDirs })
                task.mainResources.from(main.map { it.output.resourcesDir?.let(::listOf).orEmpty() })
                task.runtimeFiles.from(configuration)
                task.runtime.set(snapshot)
                task.outputFile.set(extension.outputFile)
                task.cacheDirectory.set(extension.cacheDirectory)
                task.cacheEnabled.set(extension.cacheEnabled)
                task.cacheMode.set(extension.cacheMode)
                task.targetJavaRelease.set(extension.targetJavaRelease)
                task.includeJdk.set(extension.includeJdk)
                task.additionalApiDependencies.set(extension.additionalApiDependencies)
                task.additionalApiJars.from(extension.additionalApiJars)
                task.providedArtifacts.from(extension.providedArtifacts)
                task.implementationArtifacts.from(extension.implementationArtifacts)
                task.implementationPackagePrefixes.set(extension.implementationPackagePrefixes)
                task.traceJdkBodies.set(extension.traceJdkBodies)
                task.maxTraceDepth.set(extension.maxTraceDepth)
                task.maxTraceMethods.set(extension.maxTraceMethods)
                task.interprocedural.set(extension.interprocedural)
                task.entryPoints.set(extension.entryPoints)
                task.interproceduralMaxDepth.set(extension.interproceduralMaxDepth)
                task.interproceduralMaxRecursiveVisits.set(extension.interproceduralMaxRecursiveVisits)
                task.interproceduralMaxDispatchTargets.set(extension.interproceduralMaxDispatchTargets)
                task.resolveConfiguration.set(extension.resolveConfiguration)
                task.analysisSystemProperties.set(extension.analysisSystemProperties)
            }
            project.afterEvaluate {
                val java = project.extensions.getByType(JavaPluginExtension::class.java)
                val release = project.tasks.named(main.get().compileJavaTaskName, JavaCompile::class.java)
                    .get().options.release.orNull ?: java.targetCompatibility.majorVersion.toInt()
                extension.targetJavaRelease.convention(release)
                generate.configure { task ->
                    task.applicationGroup.set(project.group.toString().takeUnless { it == "unspecified" } ?: "")
                    task.applicationName.set(project.name)
                    project.version.toString().takeUnless { it == "unspecified" }?.let(task.applicationVersion::set)
                    if (extension.analysisSystemProperties.get().isNotEmpty())
                        task.notCompatibleWithConfigurationCache("Explicit analysis property values must not be persisted in the configuration cache")
                }
            }
        }
    }
}
