package creduent

import "time"

const DefaultRootRegistryID = "creduent://creduent/registry"

// FederatedVerifyResult contains the outcome of VerifyFederatedAttestation (CREDUENT-005).
type FederatedVerifyResult struct {
	Valid         bool   `json:"valid"`
	RootRegistry  string `json:"root_registry,omitempty"`
	NodeRegistry  string `json:"node_registry,omitempty"`
	AgentID       string `json:"agent_id,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// VerifyFederatedAttestation verifies a 2-hop Root -> Node -> Agent attestation chain.
func VerifyFederatedAttestation(rootPublicKey string, nodeMetadata map[string]any, agentAttestation map[string]any) FederatedVerifyResult {
	rootAtt, _ := nodeMetadata["root_attestation"].(map[string]any)
	nodePub, _ := nodeMetadata["public_key"].(string)
	nodeID, _ := nodeMetadata["registry_id"].(string)
	if rootAtt == nil || nodePub == "" || nodeID == "" {
		return FederatedVerifyResult{Valid: false, Reason: "Missing node root_attestation, public_key, or registry_id"}
	}
	rootSig, _ := rootAtt["signature"].(string)
	okRoot, err := VerifySignature(rootAtt, rootSig, rootPublicKey)
	if err != nil || !okRoot {
		return FederatedVerifyResult{Valid: false, NodeRegistry: nodeID, Reason: "Root attestation over Node invalid"}
	}

	agentSig, _ := agentAttestation["signature"].(string)
	agentID, _ := agentAttestation["agent_id"].(string)
	okAgent, err := VerifySignature(agentAttestation, agentSig, nodePub)
	if err != nil || !okAgent {
		return FederatedVerifyResult{Valid: false, NodeRegistry: nodeID, AgentID: agentID, Reason: "Node attestation over Agent invalid"}
	}
	return FederatedVerifyResult{
		Valid:        true,
		RootRegistry: DefaultRootRegistryID,
		NodeRegistry: nodeID,
		AgentID:      agentID,
	}
}

// SignThirdPartyAttestation signs a CREDUENT-005 third-party endorsement over an agent.
func SignThirdPartyAttestation(endorserID, endorserPrivateKey, subjectAgentID, statement string, ttlSeconds int64) (map[string]any, error) {
	if ttlSeconds <= 0 {
		ttlSeconds = 86400
	}
	now := time.Now().UTC()
	doc := map[string]any{
		"version":    "1.0",
		"endorser":   endorserID,
		"subject":    subjectAgentID,
		"statement":  statement,
		"issued_at":  now.Format(time.RFC3339),
		"expires_at": now.Add(time.Duration(ttlSeconds) * time.Second).Format(time.RFC3339),
	}
	return SignDocument(doc, endorserPrivateKey)
}

// VerifyThirdPartyAttestation verifies a CREDUENT-005 third-party endorsement.
func VerifyThirdPartyAttestation(endorsement map[string]any, endorserPublicKey string) bool {
	sig, _ := endorsement["signature"].(string)
	expStr, _ := endorsement["expires_at"].(string)
	expTime, err := time.Parse(time.RFC3339, expStr)
	if err != nil || !expTime.After(time.Now().UTC()) {
		return false
	}
	ok, err := VerifySignature(endorsement, sig, endorserPublicKey)
	return err == nil && ok
}

