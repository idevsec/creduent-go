package creduent

// LeastDisclosureAgent is a minimal capability-discovery record (CREDUENT-012).
type LeastDisclosureAgent struct {
	AgentID      string   `json:"agent_id"`
	Domain       string   `json:"domain,omitempty"`
	Level        string   `json:"level,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	Endpoint     string   `json:"endpoint,omitempty"`
	PublicKey    string   `json:"public_key,omitempty"`
}

// ProjectLeastDisclosure projects a full attestation record into a least-disclosure record.
func ProjectLeastDisclosure(record map[string]any) LeastDisclosureAgent {
	agentID, _ := record["agent_id"].(string)
	domain, _ := record["domain"].(string)
	level, _ := record["level"].(string)
	endpoint, _ := record["endpoint"].(string)
	pubKey, _ := record["public_key"].(string)
	return LeastDisclosureAgent{
		AgentID:      agentID,
		Domain:       domain,
		Level:        level,
		Capabilities: stringSliceFromAny(record["capabilities"]),
		Endpoint:     endpoint,
		PublicKey:    pubKey,
	}
}

