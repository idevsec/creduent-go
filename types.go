package creduent

// KeyPair holds an Ed25519 keypair in "ed25519:<base64>" format.
type KeyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// VerifyResult contains the outcome of VerifyDocument.
type VerifyResult struct {
	Valid          bool           `json:"valid"`
	AgentID        string         `json:"agent_id,omitempty"`
	Version        string         `json:"version,omitempty"`
	DNSSECVerified bool           `json:"dnssec_verified"`
	ToolSchemaHash string         `json:"tool_schema_hash,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	Document       map[string]any `json:"document,omitempty"`
}

// ToolSchemaPinResult contains the outcome of VerifyToolSchemaPin.
type ToolSchemaPinResult struct {
	Valid        bool   `json:"valid"`
	ExpectedHash string `json:"expected_hash,omitempty"`
	ActualHash   string `json:"actual_hash,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// KeyRotationResult contains the outcome of VerifyKeyRotation.
type KeyRotationResult struct {
	Valid  bool   `json:"valid"`
	Reason string `json:"reason,omitempty"`
}

