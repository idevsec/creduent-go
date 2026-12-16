package creduent

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"io"
	"time"
)

// StatusListResult contains the outcome of CheckStatusList (CREDUENT-010).
type StatusListResult struct {
	Valid   bool   `json:"valid"`
	Revoked bool   `json:"revoked"`
	Index   int    `json:"index"`
	Reason  string `json:"reason,omitempty"`
}

// EncodeStatusList compresses revokedIndices into a signed CREDUENT-010 StatusList2021-style document.
func EncodeStatusList(listID string, revokedIndices []int, length int, issuerPrivateKey string) (map[string]any, error) {
	if length <= 0 {
		length = 131072
	}
	raw := make([]byte, (length+7)/8)
	for _, idx := range revokedIndices {
		if idx >= 0 && idx < length {
			raw[idx/8] |= 1 << (7 - (idx % 8))
		}
	}
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	doc := map[string]any{
		"version":      "1.0",
		"list_id":      listID,
		"encoding":     "zlib+base64",
		"length":       length,
		"encoded_list": base64.StdEncoding.EncodeToString(buf.Bytes()),
		"issued_at":    time.Now().UTC().Format(time.RFC3339),
	}
	return SignDocument(doc, issuerPrivateKey)
}

// CheckStatusList verifies a signed StatusList document and checks whether index is revoked in O(1).
func CheckStatusList(statusList map[string]any, index int, issuerPublicKey string) StatusListResult {
	sig, _ := statusList["signature"].(string)
	ok, err := VerifySignature(statusList, sig, issuerPublicKey)
	if err != nil || !ok {
		return StatusListResult{Valid: false, Revoked: true, Index: index, Reason: "StatusList signature invalid"}
	}
	encoded, _ := statusList["encoded_list"].(string)
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return StatusListResult{Valid: false, Revoked: true, Index: index, Reason: "StatusList base64 invalid"}
	}
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return StatusListResult{Valid: false, Revoked: true, Index: index, Reason: "StatusList zlib invalid"}
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		return StatusListResult{Valid: false, Revoked: true, Index: index, Reason: "StatusList decompression failed"}
	}
	if index < 0 || index/8 >= len(raw) {
		return StatusListResult{Valid: true, Revoked: false, Index: index}
	}
	revoked := (raw[index/8] & (1 << (7 - (index % 8)))) != 0
	return StatusListResult{Valid: true, Revoked: revoked, Index: index}
}

