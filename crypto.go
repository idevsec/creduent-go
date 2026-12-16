package creduent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"
)

// GenerateKeys creates a new Ed25519 keypair in "ed25519:<base64>" format.
func GenerateKeys() KeyPair {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("creduent: key generation failed: %v", err))
	}
	return KeyPair{
		PrivateKey: "ed25519:" + base64.StdEncoding.EncodeToString(priv.Seed()),
		PublicKey:  "ed25519:" + base64.StdEncoding.EncodeToString(pub),
	}
}

// ParsePublicKey parses an "ed25519:<base64>" or PEM Ed25519 public key.
func ParsePublicKey(publicKey string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(publicKey)
	if strings.Contains(trimmed, "BEGIN PUBLIC KEY") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, newErr("INVALID_KEY", "invalid PEM public key")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, newErr("INVALID_KEY", fmt.Sprintf("invalid PKIX public key: %v", err))
		}
		edPub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, newErr("INVALID_KEY", "expected Ed25519 public key")
		}
		return edPub, nil
	}

	encoded, ok := strings.CutPrefix(trimmed, "ed25519:")
	if !ok {
		return nil, newErr("INVALID_KEY", "expected 'ed25519:' prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, newErr("INVALID_KEY", fmt.Sprintf("invalid base64: %v", err))
	}
	switch len(raw) {
	case ed25519.PublicKeySize:
		return ed25519.PublicKey(raw), nil
	case 44:
		spkiPrefix := []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}
		if bytes.HasPrefix(raw, spkiPrefix) {
			return ed25519.PublicKey(raw[12:44]), nil
		}
	}
	return nil, newErr("INVALID_KEY", fmt.Sprintf("expected 32-byte raw or 44-byte SPKI Ed25519 key, got %d bytes", len(raw)))
}

// ParsePrivateKey parses an "ed25519:<base64>" (32-byte seed or 48-byte PKCS#8) or PEM Ed25519 private key.
func ParsePrivateKey(privateKey string) (ed25519.PrivateKey, error) {
	trimmed := strings.TrimSpace(privateKey)
	if strings.Contains(trimmed, "BEGIN PRIVATE KEY") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, newErr("INVALID_KEY", "invalid PEM private key")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, newErr("INVALID_KEY", fmt.Sprintf("invalid PKCS#8 private key: %v", err))
		}
		edPriv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, newErr("INVALID_KEY", "expected Ed25519 private key")
		}
		return edPriv, nil
	}

	encoded, ok := strings.CutPrefix(trimmed, "ed25519:")
	if !ok {
		return nil, newErr("INVALID_KEY", "expected 'ed25519:' prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, newErr("INVALID_KEY", fmt.Sprintf("invalid base64: %v", err))
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	case 48:
		parsed, err := x509.ParsePKCS8PrivateKey(raw)
		if err == nil {
			if edPriv, ok := parsed.(ed25519.PrivateKey); ok {
				return edPriv, nil
			}
		}
	}
	return nil, newErr("INVALID_KEY", fmt.Sprintf("expected 32-byte seed, 64-byte key, or 48-byte PKCS#8 key, got %d bytes", len(raw)))
}

func cmpUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}

// CanonicalizeJCS serializes a value according to RFC 8785 (JSON Canonicalization Scheme).
func CanonicalizeJCS(v any) (string, error) {
	rawBytes, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	dec := json.NewDecoder(bytes.NewReader(rawBytes))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return "", err
	}
	return canonicalizeValue(generic)
}

func canonicalizeValue(v any) (string, error) {
	switch val := v.(type) {
	case nil, bool, json.Number, string:
		b, err := json.Marshal(val)
		return string(b), err
	case []any:
		parts := make([]string, len(val))
		for i, item := range val {
			s, err := canonicalizeValue(item)
			if err != nil {
				return "", err
			}
			parts[i] = s
		}
		return "[" + strings.Join(parts, ",") + "]", nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return cmpUTF16(keys[i], keys[j]) < 0
		})
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			kb, err := json.Marshal(k)
			if err != nil {
				return "", err
			}
			vb, err := canonicalizeValue(val[k])
			if err != nil {
				return "", err
			}
			parts = append(parts, string(kb)+":"+vb)
		}
		return "{" + strings.Join(parts, ",") + "}", nil
	default:
		b, err := json.Marshal(val)
		return string(b), err
	}
}

func cloneMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// SignDocument JCS-canonicalizes doc (excluding "signature") and returns a signed copy.
func SignDocument(doc map[string]any, privateKey string) (map[string]any, error) {
	priv, err := ParsePrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	unsigned := cloneMap(doc)
	delete(unsigned, "signature")
	canon, err := CanonicalizeJCS(unsigned)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, []byte(canon))
	signed := cloneMap(unsigned)
	signed["signature"] = base64.StdEncoding.EncodeToString(sig)
	return signed, nil
}

// VerifySignature verifies an Ed25519 signature ("ed25519:<base64>" or raw base64) over a JCS payload.
func VerifySignature(doc map[string]any, signature string, publicKey string) (bool, error) {
	pub, err := ParsePublicKey(publicKey)
	if err != nil {
		return false, err
	}
	sigB64 := strings.TrimPrefix(strings.TrimSpace(signature), "ed25519:")
	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false, newErr("INVALID_SIGNATURE", "invalid Ed25519 signature encoding")
	}
	unsigned := cloneMap(doc)
	delete(unsigned, "signature")
	canon, err := CanonicalizeJCS(unsigned)
	if err != nil {
		return false, err
	}
	return ed25519.Verify(pub, []byte(canon), sigBytes), nil
}

// ComputeNextKeyHash computes "sha256:<hex>" over the validated publicKey string (matching Python/JS/Rust SDKs).
func ComputeNextKeyHash(publicKey string) (string, error) {
	if _, err := ParsePublicKey(publicKey); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(publicKey))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// VerifyKeyRotation verifies that newPublicKey matches expectedNextKeyHash.
func VerifyKeyRotation(expectedNextKeyHash string, newPublicKey string) KeyRotationResult {
	actual, err := ComputeNextKeyHash(newPublicKey)
	if err != nil {
		return KeyRotationResult{Valid: false, Reason: err.Error()}
	}
	if !hmac.Equal([]byte(strings.ToLower(expectedNextKeyHash)), []byte(strings.ToLower(actual))) {
		return KeyRotationResult{Valid: false, Reason: "rotated public key does not match pre-committed next_key_hash"}
	}
	return KeyRotationResult{Valid: true}
}

// ComputeToolSchemaHash computes "sha256:<hex>" over JCS-canonicalized tool definitions.
func ComputeToolSchemaHash(tools any) (string, error) {
	canon, err := CanonicalizeJCS(tools)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(canon))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// VerifyToolSchemaPin verifies observedTools against manifest["tool_schema_hash"].
func VerifyToolSchemaPin(manifest map[string]any, observedTools any) ToolSchemaPinResult {
	expected, _ := manifest["tool_schema_hash"].(string)
	if expected == "" {
		return ToolSchemaPinResult{Valid: true}
	}
	actual, err := ComputeToolSchemaHash(observedTools)
	if err != nil {
		return ToolSchemaPinResult{Valid: false, ExpectedHash: expected, Reason: err.Error()}
	}
	if !hmac.Equal([]byte(strings.ToLower(expected)), []byte(strings.ToLower(actual))) {
		return ToolSchemaPinResult{
			Valid:        false,
			ExpectedHash: expected,
			ActualHash:   actual,
			Reason:       "tool_schema_hash mismatch (possible rug-pull or unapproved schema mutation)",
		}
	}
	return ToolSchemaPinResult{Valid: true, ExpectedHash: expected, ActualHash: actual}
}

// VerifyWebhookSignature verifies an HMAC-SHA256 webhook signature.
func VerifyWebhookSignature(payload []byte, signatureHex string, secret string) bool {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	cleaned := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(signatureHex)), "sha256=")
	return hmac.Equal([]byte(expected), []byte(cleaned))
}

