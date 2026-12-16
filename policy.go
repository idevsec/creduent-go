package creduent

import (
	"fmt"
	"strings"
)

// PolicyRule represents an ordered rule inside an AgentPolicyObject (CREDUENT-014).
type PolicyRule struct {
	ID                   string            `json:"id"`
	Effect               AdmissionDecision `json:"effect"`
	Actions              []string          `json:"actions"`
	AllowedMethods       []string          `json:"allowed_methods,omitempty"`
	RequiredCapabilities []string          `json:"required_capabilities,omitempty"`
	MaxReversibility     string            `json:"max_reversibility,omitempty"`
}

// AgentPolicyObject (APO) is a pre-compiled in-process policy bundle (CREDUENT-014).
type AgentPolicyObject struct {
	PolicyID             string            `json:"policy_id"`
	Version              string            `json:"version"`
	DefaultEffect        AdmissionDecision `json:"default_effect"`
	RequireHTTPSignature bool              `json:"require_http_signature"`
	RequireDelegation    bool              `json:"require_delegation"`
	MinTrustLevel        string            `json:"min_trust_level"`
	AllowedNamespaces    []string          `json:"allowed_namespaces,omitempty"`
	DeniedAgents         []string          `json:"denied_agents,omitempty"`
	Rules                []PolicyRule      `json:"rules,omitempty"`
}

// PolicyContext holds pre-verified request attributes for zero-I/O EvaluatePolicy.
type PolicyContext struct {
	AgentID               string
	Action                string
	Method                string
	TrustLevel            string
	HTTPSignatureValid    bool
	DelegationValid       bool
	EffectiveCapabilities []string
	Reversibility         string
}

// PolicyDecision is the deterministic sub-10us output of EvaluatePolicy.
type PolicyDecision struct {
	Decision      AdmissionDecision `json:"decision"`
	Reason        string            `json:"reason"`
	ReasonCode    string            `json:"reason_code"`
	MatchedRuleID string            `json:"matched_rule_id,omitempty"`
}

func trustRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "unverified":
		return 0
	case "verified":
		return 1
	case "trusted":
		return 2
	default:
		return -1
	}
}

func extractNamespace(agentID string) string {
	rest := agentID
	if idx := strings.Index(agentID, "://"); idx >= 0 {
		rest = agentID[idx+3:]
	}
	for _, sep := range []string{"/", "#", "?"} {
		if idx := strings.Index(rest, sep); idx >= 0 {
			rest = rest[:idx]
		}
	}
	return strings.ToLower(rest)
}

func namespaceMatches(ns string, patterns []string) bool {
	for _, pat := range patterns {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "*" || p == ns {
			return true
		}
		if suffix, ok := strings.CutPrefix(p, "*."); ok {
			dotSuffix := "." + suffix
			if strings.HasSuffix(ns, dotSuffix) && len(ns) > len(dotSuffix) {
				return true
			}
		}
	}
	return false
}

func actionMatches(action string, patterns []string) bool {
	for _, pat := range patterns {
		if pat == "*" || pat == action {
			return true
		}
		if prefix, ok := strings.CutSuffix(pat, "*"); ok && strings.HasPrefix(action, prefix) {
			return true
		}
	}
	return false
}

// EvaluatePolicy evaluates an AgentPolicyObject in-process with fail-closed deterministic semantics.
func EvaluatePolicy(policy AgentPolicyObject, ctx PolicyContext) PolicyDecision {
	for _, denied := range policy.DeniedAgents {
		if denied == ctx.AgentID {
			return PolicyDecision{
				Decision:   DecisionDeny,
				Reason:     fmt.Sprintf("Agent %q is explicitly denied.", ctx.AgentID),
				ReasonCode: "POLICY_AGENT_DENIED",
			}
		}
	}
	if policy.RequireHTTPSignature && !ctx.HTTPSignatureValid {
		return PolicyDecision{
			Decision:   DecisionDeny,
			Reason:     "Verified CREDUENT-015 HTTP message signature is required.",
			ReasonCode: "POLICY_HTTP_SIG_REQUIRED",
		}
	}
	if policy.RequireDelegation && !ctx.DelegationValid {
		return PolicyDecision{
			Decision:   DecisionDeny,
			Reason:     "Verified CREDUENT-007 delegation or consent grant is required.",
			ReasonCode: "POLICY_DELEGATION_REQUIRED",
		}
	}
	minRank := trustRank(policy.MinTrustLevel)
	if minRank < 0 {
		minRank = 99
	}
	if trustRank(ctx.TrustLevel) < minRank {
		return PolicyDecision{
			Decision:   DecisionDeny,
			Reason:     fmt.Sprintf("Trust level %q below required %q.", ctx.TrustLevel, policy.MinTrustLevel),
			ReasonCode: "POLICY_TRUST_LEVEL_INSUFFICIENT",
		}
	}
	if len(policy.AllowedNamespaces) > 0 {
		ns := extractNamespace(ctx.AgentID)
		if !namespaceMatches(ns, policy.AllowedNamespaces) {
			return PolicyDecision{
				Decision:   DecisionDeny,
				Reason:     fmt.Sprintf("Namespace %q is not in allowed_namespaces.", ns),
				ReasonCode: "POLICY_NAMESPACE_DENIED",
			}
		}
	}

	reqMethod := strings.ToUpper(ctx.Method)
	if reqMethod == "" {
		reqMethod = "POST"
	}
	capSet := make(map[string]bool, len(ctx.EffectiveCapabilities))
	for _, c := range ctx.EffectiveCapabilities {
		capSet[c] = true
	}
	revStr := ctx.Reversibility
	if revStr == "" {
		revStr = "read-only"
	}
	ctxRev := ParseReversibilityClass(revStr)

	for _, rule := range policy.Rules {
		if !actionMatches(ctx.Action, rule.Actions) {
			continue
		}
		if len(rule.AllowedMethods) > 0 {
			methodOK := false
			for _, m := range rule.AllowedMethods {
				if strings.EqualFold(m, reqMethod) {
					methodOK = true
					break
				}
			}
			if !methodOK {
				continue
			}
		}

		for _, reqCap := range rule.RequiredCapabilities {
			if !capSet[reqCap] {
				return PolicyDecision{
					Decision:      DecisionDeny,
					Reason:        fmt.Sprintf("Missing required capability %q.", reqCap),
					ReasonCode:    "POLICY_CAPABILITY_MISSING",
					MatchedRuleID: rule.ID,
				}
			}
		}

		if rule.MaxReversibility != "" && ctxRev > ParseReversibilityClass(rule.MaxReversibility) {
			return PolicyDecision{
				Decision:      DecisionDeny,
				Reason:        fmt.Sprintf("Reversibility %q exceeds rule ceiling %q.", revStr, rule.MaxReversibility),
				ReasonCode:    "POLICY_REVERSIBILITY_EXCEEDED",
				MatchedRuleID: rule.ID,
			}
		}

		return PolicyDecision{
			Decision:      rule.Effect,
			Reason:        fmt.Sprintf("Matched rule %q.", rule.ID),
			ReasonCode:    "POLICY_RULE_" + strings.ToUpper(string(rule.Effect)),
			MatchedRuleID: rule.ID,
		}
	}

	if policy.DefaultEffect == DecisionAllow {
		return PolicyDecision{
			Decision:   DecisionAllow,
			Reason:     "No rule matched; default_effect is allow.",
			ReasonCode: "POLICY_DEFAULT_ALLOW",
		}
	}
	return PolicyDecision{
		Decision:   DecisionDeny,
		Reason:     "No rule matched; default_effect is deny.",
		ReasonCode: "POLICY_DEFAULT_DENY",
	}
}

