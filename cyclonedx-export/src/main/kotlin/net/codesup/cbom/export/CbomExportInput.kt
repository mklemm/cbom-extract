package net.codesup.cbom.export

import net.codesup.cbom.analysis.ComponentIdentity
import net.codesup.cbom.model.ArtifactProvenance
import net.codesup.cbom.model.CryptoInventory
import java.time.Instant
import java.util.UUID

/** Transport-independent relationship endpoints; the build tool supplies direct edges, not a flat classpath guess. */
sealed interface SoftwareReference {
    data object Application : SoftwareReference
    data class Artifact(val provenance: ArtifactProvenance) : SoftwareReference
}

data class SoftwareDependency(val from: SoftwareReference, val to: SoftwareReference)
data class ExportDiagnostic(val code: String, val location: String, val message: String)

data class CbomExportInput(
    val application: ComponentIdentity,
    val inventory: CryptoInventory,
    /** All scanned artifacts, including those without usage findings. */
    val artifacts: List<ArtifactProvenance> = emptyList(),
    /** Optional primary artifact to merge with the metadata component; otherwise infer only an unambiguous APPLICATION match. */
    val applicationArtifact: ArtifactProvenance? = null,
    val dependencies: List<SoftwareDependency> = emptyList(),
    val diagnostics: List<ExportDiagnostic> = emptyList(),
    /** Optional generation timestamp. */
    val timestamp: Instant? = null,
    /** Explicit document identity. By default each generation receives a fresh UUID. */
    val serialNumber: UUID? = null,
)

/** Versioned, JSON-valued property contract for evidence not expressible in the standard fields. */
object CbomProperties {
    const val PREFIX = "net.codesup.cbom:"
    const val EVIDENCE_VERSION = PREFIX + "evidence-version"
    const val EVIDENCE_SCOPE = PREFIX + "evidence-scope"
    const val DEPENDENCY_GRAPH = PREFIX + "dependency-graph"
    const val ARTIFACT = PREFIX + "artifact"
    const val ALGORITHM = PREFIX + "algorithm"
    const val CANDIDATE_CERTAINTIES = PREFIX + "candidate-certainties"
    const val FINDING = PREFIX + "finding"
    const val UNCLASSIFIED = PREFIX + "unclassified"
    const val RULE_PACK = PREFIX + "rule-pack"
    const val DIAGNOSTIC = PREFIX + "diagnostic"
}
