package creduent

import (
	"fmt"
	"strings"
	"time"
)

const MaxEphemeralTTLSeconds = 3600

// EphemeralVerifyResult contains the outcome of VerifyEphemeralPointer (CREDUENT-013).
type EphemeralVerifyResult struct {
	Valid               bool     `json:"valid"`
	ParentAgentID       string   `json:"parent_agent_id,omitempty"`
	EphemeralURI        string   `json:"ephemeral_uri,omitempty"`
	AllowedCapabilities []string `json:"allowed_capabilities,omitempty"`
	Error               string   `json:"error,omitempty"`
	ErrorCode           string   `json:"error_code,omitempty"`
}

// CreateEphemeralPointer mints a short-lived CDT-signed subagent pointer (CREDUENT-013).
func CreateEphemeralPointer(parentAgentID, parentPrivateKey, ephemeralID, ephemeralPublicKey string, capabilities []string, ttlSeconds int64) (map[string]any, error) {
	if ttlSeconds <= 0 || ttlSeconds > MaxEphemeralTTLSeconds {
		ttlSeconds = MaxEphemeralTTLSeconds
	}
	if _, _, err := ValidateAgentURI(parentAgentID); err != nil {
		return nil, err
	}
	ephemeralURI := ephemeralID
	if !strings.Contains(ephemeralID, "#ephemeral:") {
		ephemeralURI = fmt.Sprintf("%s#ephemeral:%s", parentAgentID, strings.TrimPrefix(ephemeralID, "#"))
	}
	now := time.Now().UTC()
	exp := now.Add(time.Duration(ttlSeconds) * time.Second)
	pointer := map[string]any{
		"version":              "1.0",
		"parent_agent_id":      parentAgentID,
		"ephemeral_uri":        ephemeralURI,
		"ephemeral_public_key": ephemeralPublicKey,
		"capabilities":         capabilities,
		"issued_at":            now.Format(time.RFC3339),
		"expires_at":           exp.Format(time.RFC3339),
	}
	return SignDocument(pointer, parentPrivateKey)
}

// VerifyEphemeralPointer verifies a CREDUENT-013 ephemeral subagent pointer against the parent's public key.
func VerifyEphemeralPointer(pointer map[string]any, parentPublicKey string) EphemeralVerifyResult {
	parentID, _ := pointer["parent_agent_id"].(string)
	ephURI, _ := pointer["ephemeral_uri"].(string)
	expStr, _ := pointer["expires_at"].(string)
	issStr, _ := pointer["issued_at"].(string)
	sig, _ := pointer["signature"].(string)

	if parentID == "" || !strings.HasPrefix(ephURI, parentID+"#ephemeral:") || expStr == "" || issStr == "" || sig == "" {
		return EphemeralVerifyResult{Valid: false, Error: "Malformed ephemeral pointer", ErrorCode: "EPHEMERAL_MALFORMED"}
	}
	expTime, err1 := time.Parse(time.RFC3339, expStr)
	issTime, err2 := time.Parse(time.RFC3339, issStr)
	if err1 != nil || err2 != nil {
		return EphemeralVerifyResult{Valid: false, Error: "Invalid timestamps", ErrorCode: "EPHEMERAL_MALFORMED"}
	}
	if expTime.Sub(issTime) > time.Duration(MaxEphemeralTTLSeconds)*time.Second {
		return EphemeralVerifyResult{Valid: false, Error: "Ephemeral pointer TTL exceeds 3600s ceiling", ErrorCode: "EPHEMERAL_TTL_EXCEEDED"}
	}
	if !expTime.After(time.Now().UTC()) {
		return EphemeralVerifyResult{Valid: false, Error: "Ephemeral pointer expired", ErrorCode: "EPHEMERAL_EXPIRED"}
	}
	ok, err := VerifySignature(pointer, sig, parentPublicKey)
	if err != nil || !ok {
		return EphemeralVerifyResult{Valid: false, Error: "Ephemeral pointer signature invalid", ErrorCode: "EPHEMERAL_SIGNATURE_INVALID"}
	}
	return EphemeralVerifyResult{
		Valid:               true,
		ParentAgentID:       parentID,
		EphemeralURI:        ephURI,
		AllowedCapabilities: stringSliceFromAny(pointer["capabilities"]),
	}
}

