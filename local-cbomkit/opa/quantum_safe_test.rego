package policies

import rego.v1

test_mixed_inventory if {
	report := quantum_safe with input as {"components": [
		{"type": "library", "name": "bcprov", "bom-ref": "library"},
		asset("RSA", "signature"),
		asset("ECDH", "key-agree"),
		asset("ML-KEM-768", "kem"),
		asset("SHA-256", "hash"),
		{"type": "cryptographic-asset", "bom-ref": "TLS", "cryptoProperties": {"assetType": "protocol"}},
		{"type": "cryptographic-asset", "bom-ref": "incomplete"},
	]}
	{finding["bom-ref"]: finding.result | some finding in report.findings} == {
		"RSA": "quantum-vulnerable",
		"ECDH": "quantum-vulnerable",
		"ML-KEM-768": "quantum-safe",
		"SHA-256": "na",
		"TLS": "unknown",
		"incomplete": "unknown",
	}
}

test_empty_report_has_findings_field if {
	report := quantum_safe with input as {}
	report == {"findings": []}
}

asset(name, primitive) := {
	"type": "cryptographic-asset",
	"name": name,
	"bom-ref": name,
	"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive}},
}
