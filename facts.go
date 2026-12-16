package creduent

import "strings"

// ExportAgentFacts projects a Creduent attestation into NANDA AgentFacts or OASF format.
func ExportAgentFacts(record map[string]any, format string) map[string]any {
	agentID, _ := record["agent_id"].(string)
	domain, _ := record["domain"].(string)
	endpoint, _ := record["endpoint"].(string)
	pubKey, _ := record["public_key"].(string)
	level, _ := record["level"].(string)
	caps := stringSliceFromAny(record["capabilities"])
	did := AgentToDID(agentID, "creduent", domain)

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "oasf":
		return map[string]any{
			"schema_version": "1.0.0",
			"name":           agentID,
			"did":            did,
			"domain":         domain,
			"endpoints":      []string{endpoint},
			"skills":         caps,
			"trust_level":    level,
			"public_key":     pubKey,
		}
	default: // nanda
		return map[string]any{
			"id":           agentID,
			"did":          did,
			"domain":       domain,
			"endpoint":     endpoint,
			"capabilities": caps,
			"public_key":   pubKey,
			"trust": map[string]any{
				"protocol": "creduent",
				"level":    level,
			},
		}
	}
}

