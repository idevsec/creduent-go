package creduent

import "strings"

// ReversibilityClass classifies tool side-effects for ProvenanceGuard.
type ReversibilityClass int

const (
	ReversibilityReadOnly ReversibilityClass = iota
	ReversibilitySoftWrite
	ReversibilityExternalReversible
	ReversibilityIrreversible
)

// ParseReversibilityClass parses a reversibility label (fail-closed to Irreversible).
func ParseReversibilityClass(raw string) ReversibilityClass {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "read-only", "read_only", "readonly", "read":
		return ReversibilityReadOnly
	case "reversible", "soft_write", "softwrite", "write_local":
		return ReversibilitySoftWrite
	case "external-reversible", "external_reversible":
		return ReversibilityExternalReversible
	default:
		return ReversibilityIrreversible
	}
}

// AdmissionDecision represents the PEP decision.
type AdmissionDecision string

const (
	DecisionAllow           AdmissionDecision = "allow"
	DecisionRequireApproval AdmissionDecision = "require_approval"
	DecisionDeny            AdmissionDecision = "deny"
)

// AdmissionRequest contains inputs to EvaluateAdmission.
type AdmissionRequest struct {
	Agent              map[string]any
	ToolName           string
	ReversibilityClass string
	ObservedTools      any
	IsRegistryBound    bool
	RequireDNSSEC      bool
	HasStewardApproval bool
	DelegationValid    *bool
}

// AdmissionResult contains the deterministic PEP outcome.
type AdmissionResult struct {
	Decision        AdmissionDecision  `json:"decision"`
	IdentityValid   bool               `json:"identity_valid"`
	ToolSchemaValid bool               `json:"tool_schema_valid"`
	DNSSECValid     bool               `json:"dnssec_valid"`
	DelegationValid bool               `json:"delegation_valid"`
	Reversibility   ReversibilityClass `json:"reversibility"`
	Reason          string             `json:"reason"`
}

// EvaluateAdmission enforces identity, registry binding, tool-schema pin, delegation, and reversibility gating.
func EvaluateAdmission(req AdmissionRequest) AdmissionResult {
	vRes := VerifyDocument(req.Agent, "")
	rev := ParseReversibilityClass(req.ReversibilityClass)
	delValid := true
	if req.DelegationValid != nil {
		delValid = *req.DelegationValid
	}

	if !vRes.Valid {
		return AdmissionResult{
			Decision:        DecisionDeny,
			IdentityValid:   false,
			DelegationValid: delValid,
			Reversibility:   rev,
			Reason:          vRes.Reason,
		}
	}
	if !req.IsRegistryBound {
		return AdmissionResult{
			Decision:        DecisionDeny,
			IdentityValid:   true,
			DNSSECValid:     vRes.DNSSECVerified,
			DelegationValid: delValid,
			Reversibility:   rev,
			Reason:          "Agent is not bound to an active registry attestation",
		}
	}
	if req.RequireDNSSEC && !vRes.DNSSECVerified {
		return AdmissionResult{
			Decision:        DecisionDeny,
			IdentityValid:   true,
			DelegationValid: delValid,
			Reversibility:   rev,
			Reason:          "DNSSEC verification required but not present",
		}
	}
	toolValid := true
	if req.ObservedTools != nil {
		pin := VerifyToolSchemaPin(req.Agent, req.ObservedTools)
		toolValid = pin.Valid
		if !pin.Valid {
			return AdmissionResult{
				Decision:        DecisionDeny,
				IdentityValid:   true,
				ToolSchemaValid: false,
				DNSSECValid:     vRes.DNSSECVerified,
				DelegationValid: delValid,
				Reversibility:   rev,
				Reason:          pin.Reason,
			}
		}
	}
	if !delValid {
		return AdmissionResult{
			Decision:        DecisionDeny,
			IdentityValid:   true,
			ToolSchemaValid: toolValid,
			DNSSECValid:     vRes.DNSSECVerified,
			DelegationValid: false,
			Reversibility:   rev,
			Reason:          "CDT delegation verification failed",
		}
	}
	if rev >= ReversibilityExternalReversible && !req.HasStewardApproval {
		return AdmissionResult{
			Decision:        DecisionRequireApproval,
			IdentityValid:   true,
			ToolSchemaValid: toolValid,
			DNSSECValid:     vRes.DNSSECVerified,
			DelegationValid: true,
			Reversibility:   rev,
			Reason:          "High-impact tool invocation requires human/steward approval",
		}
	}
	return AdmissionResult{
		Decision:        DecisionAllow,
		IdentityValid:   true,
		ToolSchemaValid: toolValid,
		DNSSECValid:     vRes.DNSSECVerified,
		DelegationValid: true,
		Reversibility:   rev,
		Reason:          "All admission checks passed",
	}
}

