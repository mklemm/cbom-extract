package net.codesup.cbom.gradle

import net.codesup.cbom.client.runUpload
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.TaskAction
import org.gradle.work.DisableCachingByDefault

/** No task dependency on generation, no credential values in Gradle task inputs. */
@DisableCachingByDefault(because = "Explicit remote publication is a side effect")
abstract class UploadCbomTask : DefaultTask() {
    @get:Internal abstract val inputFile: RegularFileProperty
    @get:Internal abstract val baseDirectory: DirectoryProperty

    init {
        notCompatibleWithConfigurationCache("Publication uses credentials from the task process environment")
        outputs.upToDateWhen { false }
    }

    @TaskAction
    fun upload() {
        val status = runUpload(System::getenv, logger::lifecycle, logger::error,
            inputFile.get().asFile.toPath(), baseDirectory.get().asFile.toPath())
        if (status != 0) throw GradleException("CBOM upload failed (exit code $status); the local CBOM was not modified")
    }
}
