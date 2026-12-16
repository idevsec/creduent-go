package creduent

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// HTTPSignatureResult holds the verification outcome of VerifyHTTPRequest (CREDUENT-015).
type HTTPSignatureResult struct {
	Valid             bool     `json:"valid"`
	KeyID             string   `json:"keyid,omitempty"`
	CoveredComponents []string `json:"covered_components,omitempty"`
	Created           int64    `json:"created,omitempty"`
	Expires           int64    `json:"expires,omitempty"`
	Nonce             string   `json:"nonce,omitempty"`
	Tag               string   `json:"tag,omitempty"`
	Error             string   `json:"error,omitempty"`
	ErrorCode         string   `json:"error_code,omitempty"`
}

// SignHTTPRequestOptions configures SignHTTPRequest.
type SignHTTPRequestOptions struct {
	Headers              map[string]string
	Body                 []byte
	AdditionalComponents []string
	Label                string
	Created              int64
	ExpiresInSeconds     int64
	Nonce                string
	Tag                  string
}

// VerifyHTTPRequestOptions configures VerifyHTTPRequest.
type VerifyHTTPRequestOptions struct {
	Body                []byte
	TrustedPublicKeys   map[string]string
	MaxAgeSeconds       int64
	MaxClockSkewSeconds int64
	SeenNonces          map[string]bool
	Label               string
	Now                 int64
}

// ComputeContentDigest computes an RFC 9530 SHA-256 Content-Digest header value.
func ComputeContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

func resolveHTTPComponent(comp, method, rawURL string, lowerHeaders map[string]string) (string, bool) {
	switch comp {
	case "@method":
		return strings.ToUpper(method), true
	case "@target-uri":
		return rawURL, true
	case "@authority", "@path", "@scheme", "@query":
		u, err := url.Parse(rawURL)
		if err != nil {
			return "", false
		}
		switch comp {
		case "@authority":
			return strings.ToLower(u.Host), true
		case "@path":
			if u.Path == "" {
				return "/", true
			}
			return u.Path, true
		case "@scheme":
			return strings.ToLower(u.Scheme), true
		case "@query":
			return "?" + u.RawQuery, true
		}
	}
	if strings.HasPrefix(comp, "@") {
		return "", false
	}
	v, ok := lowerHeaders[strings.ToLower(comp)]
	if !ok {
		return "", false
	}
	return strings.Join(strings.Fields(v), " "), true
}

func buildHTTPSigBase(components []string, sigParamsValue, method, rawURL string, lowerHeaders map[string]string) (string, error) {
	lines := make([]string, 0, len(components)+1)
	for _, c := range components {
		val, ok := resolveHTTPComponent(c, method, rawURL, lowerHeaders)
		if !ok {
			return "", fmt.Errorf("missing covered component %q", c)
		}
		lines = append(lines, fmt.Sprintf("%q: %s", c, val))
	}
	lines = append(lines, fmt.Sprintf("\"@signature-params\": %s", sigParamsValue))
	return strings.Join(lines, "\n"), nil
}

// SignHTTPRequest signs an HTTP request per RFC 9421 / CREDUENT-015 using Ed25519.
func SignHTTPRequest(method, rawURL, privateKey, keyid string, opts SignHTTPRequestOptions) (map[string]string, error) {
	if strings.TrimSpace(keyid) == "" {
		return nil, newErr("HTTP_SIG_MALFORMED", "keyid must be a non-empty creduent:// or DID string")
	}
	priv, err := ParsePrivateKey(privateKey)
	if err != nil {
		return nil, err
	}

	lowerHeaders := make(map[string]string, len(opts.Headers)+1)
	for k, v := range opts.Headers {
		lowerHeaders[strings.ToLower(k)] = v
	}

	components := []string{"@method", "@target-uri"}
	emitted := make(map[string]string)

	if len(opts.Body) > 0 {
		digest := ComputeContentDigest(opts.Body)
		emitted["Content-Digest"] = digest
		lowerHeaders["content-digest"] = digest
		components = append(components, "content-digest")
	}
	for _, extra := range opts.AdditionalComponents {
		c := strings.ToLower(strings.TrimSpace(extra))
		if c == "" {
			continue
		}
		exists := false
		for _, prev := range components {
			if prev == c {
				exists = true
				break
			}
		}
		if !exists {
			components = append(components, c)
		}
	}

	createdTS := opts.Created
	if createdTS == 0 {
		createdTS = time.Now().Unix()
	}
	nonce := opts.Nonce
	if nonce == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		nonce = hex.EncodeToString(b)
	}
	tag := opts.Tag
	if tag == "" {
		tag = "creduent-agent-http"
	}
	label := opts.Label
	if label == "" {
		label = "sig1"
	}

	quotedComps := make([]string, len(components))
	for i, c := range components {
		quotedComps[i] = fmt.Sprintf("%q", c)
	}
	paramParts := []string{fmt.Sprintf("created=%d", createdTS)}
	if opts.ExpiresInSeconds > 0 {
		paramParts = append(paramParts, fmt.Sprintf("expires=%d", createdTS+opts.ExpiresInSeconds))
	}
	paramParts = append(paramParts, fmt.Sprintf("keyid=%q", keyid), `alg="ed25519"`, fmt.Sprintf("nonce=%q", nonce), fmt.Sprintf("tag=%q", tag))

	sigParamsValue := fmt.Sprintf("(%s);%s", strings.Join(quotedComps, " "), strings.Join(paramParts, ";"))
	sigBase, err := buildHTTPSigBase(components, sigParamsValue, method, rawURL, lowerHeaders)
	if err != nil {
		return nil, newErr("HTTP_SIG_MALFORMED", err.Error())
	}

	sigB64 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(sigBase)))
	emitted["Signature-Input"] = fmt.Sprintf("%s=%s", label, sigParamsValue)
	emitted["Signature"] = fmt.Sprintf("%s=:%s:", label, sigB64)
	return emitted, nil
}

func parseSigInputHeader(hdr, targetLabel string) (string, []string, string, map[string]string, bool) {
	for _, entry := range strings.Split(hdr, ",") {
		entry = strings.TrimSpace(entry)
		lbl, rest, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		lbl = strings.TrimSpace(lbl)
		if targetLabel != "" && lbl != targetLabel {
			continue
		}
		if !strings.HasPrefix(rest, "(") {
			continue
		}
		closeIdx := strings.Index(rest, ")")
		if closeIdx < 0 {
			continue
		}
		inner := rest[1:closeIdx]
		rawParams := rest[closeIdx+1:]

		var comps []string
		for _, tok := range strings.Fields(inner) {
			comps = append(comps, strings.Trim(tok, `"`))
		}
		params := make(map[string]string)
		for _, p := range strings.Split(rawParams, ";") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			k, v, ok := strings.Cut(p, "=")
			if !ok {
				continue
			}
			params[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
		}
		return lbl, comps, rest, params, true
	}
	return "", nil, "", nil, false
}

func extractHTTPSig(hdr, label string) ([]byte, bool) {
	for _, entry := range strings.Split(hdr, ",") {
		entry = strings.TrimSpace(entry)
		lbl, rest, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(lbl) != label {
			continue
		}
		rest = strings.TrimSpace(rest)
		if strings.HasPrefix(rest, ":") && strings.HasSuffix(rest, ":") && len(rest) >= 2 {
			raw, err := base64.StdEncoding.DecodeString(rest[1 : len(rest)-1])
			if err == nil {
				return raw, true
			}
		}
	}
	return nil, false
}

// VerifyHTTPRequest verifies an RFC 9421 / CREDUENT-015 signed HTTP request.
func VerifyHTTPRequest(method, rawURL string, headers map[string]string, opts VerifyHTTPRequestOptions) HTTPSignatureResult {
	lowerHeaders := make(map[string]string, len(headers))
	for k, v := range headers {
		lowerHeaders[strings.ToLower(k)] = v
	}
	sigInputHdr := lowerHeaders["signature-input"]
	sigHdr := lowerHeaders["signature"]
	if sigInputHdr == "" || sigHdr == "" {
		return HTTPSignatureResult{Valid: false, Error: "Missing Signature or Signature-Input header.", ErrorCode: "HTTP_SIG_MISSING"}
	}

	lbl, comps, sigParamsVal, params, ok := parseSigInputHeader(sigInputHdr, opts.Label)
	if !ok {
		return HTTPSignatureResult{Valid: false, Error: "Malformed Signature-Input header.", ErrorCode: "HTTP_SIG_MALFORMED"}
	}
	sigBytes, ok := extractHTTPSig(sigHdr, lbl)
	if !ok {
		return HTTPSignatureResult{Valid: false, CoveredComponents: comps, Error: "Missing or malformed Signature.", ErrorCode: "HTTP_SIG_MALFORMED"}
	}

	alg := params["alg"]
	keyid := params["keyid"]
	createdRaw := params["created"]
	nonce := params["nonce"]
	tag := params["tag"]
	if alg != "ed25519" || keyid == "" || createdRaw == "" {
		return HTTPSignatureResult{Valid: false, KeyID: keyid, CoveredComponents: comps, Error: "Signature-Input requires alg=\"ed25519\", keyid, and created.", ErrorCode: "HTTP_SIG_MALFORMED"}
	}
	createdTS, err := strconv.ParseInt(createdRaw, 10, 64)
	if err != nil {
		return HTTPSignatureResult{Valid: false, KeyID: keyid, CoveredComponents: comps, Error: "Invalid integer created timestamp.", ErrorCode: "HTTP_SIG_MALFORMED"}
	}
	var expiresTS int64
	if expRaw, hasExp := params["expires"]; hasExp {
		expiresTS, err = strconv.ParseInt(expRaw, 10, 64)
		if err != nil {
			return HTTPSignatureResult{Valid: false, KeyID: keyid, CoveredComponents: comps, Error: "Invalid integer expires timestamp.", ErrorCode: "HTTP_SIG_MALFORMED"}
		}
	}

	nowTS := opts.Now
	if nowTS == 0 {
		nowTS = time.Now().Unix()
	}
	maxAge := opts.MaxAgeSeconds
	if maxAge <= 0 {
		maxAge = 300
	}
	maxSkew := opts.MaxClockSkewSeconds
	if maxSkew <= 0 {
		maxSkew = 60
	}
	if createdTS > nowTS+maxSkew || nowTS-createdTS > maxAge || (expiresTS > 0 && nowTS > expiresTS) {
		return HTTPSignatureResult{Valid: false, KeyID: keyid, CoveredComponents: comps, Created: createdTS, Expires: expiresTS, Nonce: nonce, Tag: tag, Error: "Signature expired or outside clock skew window.", ErrorCode: "HTTP_SIG_EXPIRED"}
	}

	nonceKey := keyid + "|" + nonce
	if opts.SeenNonces != nil {
		if nonce == "" {
			return HTTPSignatureResult{Valid: false, KeyID: keyid, CoveredComponents: comps, Created: createdTS, Expires: expiresTS, Tag: tag, Error: "Nonce parameter is required when anti-replay is enabled.", ErrorCode: "HTTP_SIG_REPLAY"}
		}
		if opts.SeenNonces[nonceKey] {
			return HTTPSignatureResult{Valid: false, KeyID: keyid, CoveredComponents: comps, Created: createdTS, Expires: expiresTS, Nonce: nonce, Tag: tag, Error: "Replayed HTTP signature nonce detected.", ErrorCode: "HTTP_SIG_REPLAY"}
		}
	}

	hasDigestComp := false
	for _, c := range comps {
		if c == "content-digest" {
			hasDigestComp = true
			break
		}
	}
	if hasDigestComp || (lowerHeaders["content-digest"] != "" && len(opts.Body) > 0) {
		expectedDigest := ComputeContentDigest(opts.Body)
		if !hmac.Equal([]byte(lowerHeaders["content-digest"]), []byte(expectedDigest)) {
			return HTTPSignatureResult{Valid: false, KeyID: keyid, CoveredComponents: comps, Created: createdTS, Expires: expiresTS, Nonce: nonce, Tag: tag, Error: "Content-Digest does not match request body.", ErrorCode: "HTTP_SIG_DIGEST_MISMATCH"}
		}
	}

	pubStr := opts.TrustedPublicKeys[keyid]
	if pubStr == "" {
		return HTTPSignatureResult{Valid: false, KeyID: keyid, CoveredComponents: comps, Created: createdTS, Expires: expiresTS, Nonce: nonce, Tag: tag, Error: fmt.Sprintf("Public key not found for keyid %q.", keyid), ErrorCode: "HTTP_SIG_KEY_NOT_FOUND"}
	}
	pub, err := ParsePublicKey(pubStr)
	if err != nil {
		return HTTPSignatureResult{Valid: false, KeyID: keyid, CoveredComponents: comps, Created: createdTS, Expires: expiresTS, Nonce: nonce, Tag: tag, Error: err.Error(), ErrorCode: "HTTP_SIG_INVALID"}
	}
	sigBase, err := buildHTTPSigBase(comps, sigParamsVal, method, rawURL, lowerHeaders)
	if err != nil {
		return HTTPSignatureResult{Valid: false, KeyID: keyid, CoveredComponents: comps, Created: createdTS, Expires: expiresTS, Nonce: nonce, Tag: tag, Error: err.Error(), ErrorCode: "HTTP_SIG_MALFORMED"}
	}
	if !ed25519.Verify(pub, []byte(sigBase), sigBytes) {
		return HTTPSignatureResult{Valid: false, KeyID: keyid, CoveredComponents: comps, Created: createdTS, Expires: expiresTS, Nonce: nonce, Tag: tag, Error: "HTTP Message Signature Ed25519 verification failed.", ErrorCode: "HTTP_SIG_INVALID"}
	}

	if opts.SeenNonces != nil && nonce != "" {
		opts.SeenNonces[nonceKey] = true
	}
	return HTTPSignatureResult{
		Valid:             true,
		KeyID:             keyid,
		CoveredComponents: comps,
		Created:           createdTS,
		Expires:           expiresTS,
		Nonce:             nonce,
		Tag:               tag,
	}
}

