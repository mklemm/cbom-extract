package policies

import rego.v1

# Local development policy based on CBOMkit 2.3.0's basic backend policy.
# Evaluate only cryptographic assets and retain unknowns when evidence is incomplete.
asymmetric := {"signature", "key-agree", "kem", "pke"}
unclear := {"unknown", "other"}
non_asymmetric := {
	"ae", "block-cipher", "combiner", "drbg", "hash", "kdf", "mac",
	"stream-cipher", "xof",
}

pqc_names := {
	"ml-kem", "ml-dsa", "slh-dsa", "pqxdh", "bike", "mceliece", "frodokem",
	"hqc", "kyber", "ntru", "crystals", "falcon", "mayo", "sphincs", "xmss", "lms",
}
pqc_oids := {
	"1.3.6.1.4.1.2.267.12.4.4", "1.3.6.1.4.1.2.267.12.6.5", "1.3.6.1.4.1.2.267.12.8.7",
	"1.3.9999.6.4.16", "1.3.9999.6.7.16", "1.3.9999.6.4.13", "1.3.9999.6.7.13",
	"1.3.9999.6.5.12", "1.3.9999.6.8.12", "1.3.9999.6.5.10", "1.3.9999.6.8.10",
	"1.3.9999.6.6.12", "1.3.9999.6.9.12", "1.3.9999.6.6.10", "1.3.9999.6.9.10",
	"1.3.6.1.4.1.22554.5.6.1", "1.3.6.1.4.1.22554.5.6.2", "1.3.6.1.4.1.22554.5.6.3",
}

quantum_safe := {"findings": [finding |
	some component in object.get(input, "components", [])
	component.type == "cryptographic-asset"
	is_string(component["bom-ref"])
	finding := object.union({"bom-ref": component["bom-ref"]}, assess(component))
]}

assess(component) := {"rule": "reported_nist_quantum_level", "result": "quantum-safe"} if {
	level := object.get(component, ["cryptoProperties", "algorithmProperties", "nistQuantumSecurityLevel"], 0)
	is_number(level)
	level > 0
} else := {"rule": "known_post_quantum_algorithm", "result": "quantum-safe"} if {
	primitive(component) in asymmetric | unclear
	known_post_quantum_algorithm(component)
} else := {"rule": "asymmetric_algorithm", "result": "quantum-vulnerable"} if {
	primitive(component) in asymmetric
} else := {"rule": "non_asymmetric_primitive", "result": "na"} if {
	primitive(component) in non_asymmetric
} else := {"rule": "insufficient_algorithm_metadata", "result": "unknown"}

primitive(component) := object.get(component, ["cryptoProperties", "algorithmProperties", "primitive"], "")

known_post_quantum_algorithm(component) if {
	component.cryptoProperties.oid in pqc_oids
}

known_post_quantum_algorithm(component) if {
	some family in pqc_names
	contains(lower(component.name), family)
}
