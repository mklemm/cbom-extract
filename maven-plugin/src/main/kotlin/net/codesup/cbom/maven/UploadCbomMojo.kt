package net.codesup.cbom.maven

import net.codesup.cbom.client.runUpload
import org.apache.maven.plugin.AbstractMojo
import org.apache.maven.plugin.MojoExecutionException
import org.apache.maven.plugins.annotations.Mojo
import org.apache.maven.plugins.annotations.Parameter
import org.apache.maven.project.MavenProject
import java.io.File

/** Deliberately has no lifecycle phase, dependency resolution, or generation precondition. */
@Mojo(name = "upload", threadSafe = true)
class UploadCbomMojo : AbstractMojo() {
    @Parameter(defaultValue = "\${project}", readonly = true, required = true)
    private lateinit var project: MavenProject
    @Parameter(defaultValue = "\${project.build.directory}/reports/cbom.json", property = "cbom.outputFile")
    private lateinit var outputFile: File
    @Parameter(property = "cbom.upload.baseUrl")
    private var uploadBaseUrl: String? = null
    @Parameter(property = "cbom.upload.authMode")
    private var uploadAuthMode: String? = null
    @Parameter(property = "cbom.upload.allowInsecureHttp")
    private var uploadAllowInsecureHttp: Boolean? = null
    @Parameter(defaultValue = "false", property = "cbom.skip")
    private var skip = false

    override fun execute() {
        if (skip || project.packaging == "pom") {
            log.info("Skipping CBOM upload for ${project.artifactId}")
            return
        }
        val settings = mapOf(
            "CBOMKIT_BASE_URL" to uploadBaseUrl,
            "CBOMKIT_AUTH_MODE" to uploadAuthMode,
            "CBOMKIT_ALLOW_INSECURE_HTTP" to uploadAllowInsecureHttp?.toString(),
        )
        val status = runUpload({ settings[it] ?: System.getenv(it) }, { log.info(it) }, { log.error(it) },
            outputFile.toPath(), project.basedir.toPath())
        if (status != 0) throw MojoExecutionException("CBOM upload failed (exit code $status); the local CBOM was not modified")
    }
}
