package creduent

import "time"

const W3CVCv2Context = "https://www.w3.org/ns/credentials/v2"

// VCVerifyResult contains the outcome of VerifyVerifiableCredential (CREDUENT-011).
type VCVerifyResult struct {
	Valid   bool   `json:"valid"`
	Issuer  string `json:"issuer,omitempty"`
	Subject string `json:"subject,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// ExportVerifiableCredential wraps a Creduent attestation into a signed W3C Verifiable Credential v2.0.
func ExportVerifiableCredential(attestation map[string]any, issuerID, issuerPrivateKey string) (map[string]any, error) {
	agentID, _ := attestation["agent_id"].(string)
	vc := map[string]any{
		"@context": []string{W3CVCv2Context},
		"id":       randomHexID(),
		"type":     []string{"VerifiableCredential", "CreduentAgentAttestation"},
		"issuer":   issuerID,
		"validFrom": time.Now().UTC().Format(time.RFC3339),
		"credentialSubject": map[string]any{
			"id":           agentID,
			"domain":       attestation["domain"],
			"owner":        attestation["owner"],
			"level":        attestation["level"],
			"public_key":   attestation["public_key"],
			"capabilities": attestation["capabilities"],
		},
	}
	return SignDocument(vc, issuerPrivateKey)
}

// VerifyVerifiableCredential verifies a W3C VC v2.0 exported by ExportVerifiableCredential.
func VerifyVerifiableCredential(vc map[string]any, issuerPublicKey string) VCVerifyResult {
	sig, _ := vc["signature"].(string)
	issuer, _ := vc["issuer"].(string)
	subjMap, _ := vc["credentialSubject"].(map[string]any)
	subj, _ := subjMap["id"].(string)
	if sig == "" || issuer == "" || subj == "" {
		return VCVerifyResult{Valid: false, Reason: "Malformed W3C VC v2.0"}
	}
	ok, err := VerifySignature(vc, sig, issuerPublicKey)
	if err != nil || !ok {
		return VCVerifyResult{Valid: false, Issuer: issuer, Subject: subj, Reason: "VC signature invalid"}
	}
	return VCVerifyResult{Valid: true, Issuer: issuer, Subject: subj}
}

