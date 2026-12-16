package creduent

import (
	"fmt"
	"strings"
)

// AgentToDID converts a creduent:// or agent:// URI to did:creduent or did:web.
func AgentToDID(agentURI, method, domain string) string {
	cleaned := strings.TrimPrefix(strings.TrimPrefix(agentURI, "creduent://"), "agent://")
	parts := strings.Split(strings.Split(cleaned, "#")[0], "/")
	ns := ""
	name := ""
	if len(parts) >= 1 {
		ns = parts[0]
	}
	if len(parts) >= 2 {
		name = parts[1]
	}
	if strings.EqualFold(method, "web") {
		d := domain
		if d == "" {
			d = ns
		}
		return fmt.Sprintf("did:web:%s:agent:%s", d, name)
	}
	return fmt.Sprintf("did:creduent:%s:%s", ns, name)
}

// DIDToAgent converts a did:creduent or did:web identifier back to a creduent:// URI.
func DIDToAgent(did string) string {
	if rest, ok := strings.CutPrefix(did, "did:creduent:"); ok {
		parts := strings.SplitN(rest, ":", 2)
		if len(parts) == 2 {
			return fmt.Sprintf("creduent://%s/%s", parts[0], parts[1])
		}
	}
	if rest, ok := strings.CutPrefix(did, "did:web:"); ok {
		parts := strings.Split(rest, ":")
		if len(parts) >= 3 && parts[len(parts)-2] == "agent" {
			return fmt.Sprintf("creduent://%s/%s", parts[0], parts[len(parts)-1])
		}
	}
	return did
}

// AgentToDIDDocument generates a W3C DID Document for a Creduent agent.
func AgentToDIDDocument(agentURI, publicKey, endpoint, domain string) map[string]any {
	did := AgentToDID(agentURI, "creduent", domain)
	webDID := AgentToDID(agentURI, "web", domain)
	keyID := did + "#key-1"
	doc := map[string]any{
		"@context":           []string{"https://www.w3.org/ns/did/v1"},
		"id":                 did,
		"alsoKnownAs":        []string{agentURI, webDID},
		"verificationMethod": []map[string]any{{"id": keyID, "type": "Ed25519VerificationKey2020", "controller": did, "publicKeyMultibase": publicKey}},
		"authentication":     []string{keyID},
	}
	if endpoint != "" {
		doc["service"] = []map[string]any{{"id": did + "#agent-endpoint", "type": "CreduentAgentEndpoint", "serviceEndpoint": endpoint}}
	}
	return doc
}

