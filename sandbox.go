package creduent

// SandboxCallRequest contains inputs for EvaluateSandboxCall.
type SandboxCallRequest struct {
	Agent              map[string]any
	ExpectedAgentID    string
	ToolName           string
	ReversibilityClass string
	OutboundURL        string
	ObservedTools      any
	IsRegistryBound    bool
	RequireDNSSEC      bool
	HasStewardApproval bool
	DelegationChain    []map[string]any
	IssuerKeys         map[string]string
}

// SandboxCallResult contains the decision of EvaluateSandboxCall.
type SandboxCallResult struct {
	Decision  AdmissionDecision `json:"decision"`
	SSRFSafe  bool              `json:"ssrf_safe"`
	SafeURL   string            `json:"safe_url,omitempty"`
	Admission AdmissionResult   `json:"admission"`
}

// EvaluateSandboxCall enforces cross-namespace spoofing checks, SSRF URL safety, CDT delegation, and admission gating.
func EvaluateSandboxCall(req SandboxCallRequest) SandboxCallResult {
	rev := ParseReversibilityClass(req.ReversibilityClass)
	if req.ExpectedAgentID != "" {
		v := VerifyDocument(req.Agent, req.ExpectedAgentID)
		if !v.Valid {
			return SandboxCallResult{
				Decision: DecisionDeny,
				SSRFSafe: req.OutboundURL == "",
				Admission: AdmissionResult{
					Decision:      DecisionDeny,
					Reversibility: rev,
					Reason:        v.Reason,
				},
			}
		}
	}

	safeURL := ""
	if req.OutboundURL != "" {
		parsed, err := AssertSafeTargetURL(req.OutboundURL)
		if err != nil {
			return SandboxCallResult{
				Decision: DecisionDeny,
				SSRFSafe: false,
				Admission: AdmissionResult{
					Decision:        DecisionDeny,
					IdentityValid:   true,
					ToolSchemaValid: true,
					DelegationValid: true,
					Reversibility:   rev,
					Reason:          err.Error(),
				},
			}
		}
		safeURL = parsed.String()
	}

	var delValid *bool
	if len(req.DelegationChain) > 0 {
		res := VerifyDelegationChain(req.DelegationChain, req.IssuerKeys, req.ToolName)
		ok := res.Valid
		delValid = &ok
	}

	adm := EvaluateAdmission(AdmissionRequest{
		Agent:              req.Agent,
		ToolName:           req.ToolName,
		ReversibilityClass: req.ReversibilityClass,
		ObservedTools:      req.ObservedTools,
		IsRegistryBound:    req.IsRegistryBound,
		RequireDNSSEC:      req.RequireDNSSEC,
		HasStewardApproval: req.HasStewardApproval,
		DelegationValid:    delValid,
	})
	return SandboxCallResult{
		Decision:  adm.Decision,
		SSRFSafe:  true,
		SafeURL:   safeURL,
		Admission: adm,
	}
}

