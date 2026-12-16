package creduent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"time"
)

const MaxCDTChainDepth = 8

// DelegationVerifyResult contains the outcome of VerifyDelegationChain.
type DelegationVerifyResult struct {
	Valid               bool     `json:"valid"`
	Error               string   `json:"error,omitempty"`
	ErrorCode           string   `json:"error_code,omitempty"`
	ChainDepth          int      `json:"chain_depth"`
	RootDelegator       string   `json:"root_delegator,omitempty"`
	LeafDelegate        string   `json:"leaf_delegate,omitempty"`
	AllowedCapabilities []string `json:"allowed_capabilities,omitempty"`
	AllowedActions      []string `json:"allowed_actions,omitempty"`
}

// TwoTierDelegationResult contains the outcome of VerifyTwoTierDelegation (CREDUENT-007 Section 12).
type TwoTierDelegationResult struct {
	Valid               bool     `json:"valid"`
	Error               string   `json:"error,omitempty"`
	ErrorCode           string   `json:"error_code,omitempty"`
	Grantor             string   `json:"grantor,omitempty"`
	AgentID             string   `json:"agent_id,omitempty"`
	LeafDelegate        string   `json:"leaf_delegate,omitempty"`
	EffectiveAuthority  []string `json:"effective_authority"`
	ChainDepth          int      `json:"chain_depth"`
}

func randomHexID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "urn:uuid:" + hex.EncodeToString(b)
}

func stringSliceFromAny(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		if s, ok2 := v.([]string); ok2 {
			return append([]string(nil), s...)
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// SignDelegation creates and signs a CREDUENT-007 Capability Delegation Token (CDT).
func SignDelegation(issuer, subject string, capabilities, allowedActions []string, issuerPrivateKey string, ttlSeconds int64) (map[string]any, error) {
	if ttlSeconds <= 0 {
		ttlSeconds = 300
	}
	now := time.Now().UTC()
	exp := now.Add(time.Duration(ttlSeconds) * time.Second)
	doc := map[string]any{
		"version":      "1.0",
		"token_id":     randomHexID(),
		"issuer":       issuer,
		"subject":      subject,
		"capabilities": capabilities,
		"issued_at":    now.Format(time.RFC3339),
		"expires_at":   exp.Format(time.RFC3339),
	}
	if len(allowedActions) > 0 {
		doc["allowed_actions"] = allowedActions
	}
	return SignDocument(doc, issuerPrivateKey)
}

// SignPoPHeader signs a Proof-of-Possession (PoP) header over METHOD|PATH|TIMESTAMP|TOKEN_ID.
func SignPoPHeader(delegatePrivateKey, httpMethod, uriPath, tokenID, timestamp string) (string, string, error) {
	priv, err := ParsePrivateKey(delegatePrivateKey)
	if err != nil {
		return "", "", err
	}
	ts := timestamp
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	msg := fmt.Sprintf("%s|%s|%s|%s", strings.ToUpper(httpMethod), uriPath, ts, tokenID)
	sig := ed25519.Sign(priv, []byte(msg))
	return base64.StdEncoding.EncodeToString(sig), ts, nil
}

// VerifyPoPHeader verifies a Proof-of-Possession (PoP) signature within maxSkewSeconds.
func VerifyPoPHeader(popSignature, timestamp, delegatePublicKey, httpMethod, uriPath, tokenID string, maxSkewSeconds int64) bool {
	if popSignature == "" || timestamp == "" || delegatePublicKey == "" {
		return false
	}
	if maxSkewSeconds <= 0 {
		maxSkewSeconds = 60
	}
	ts, err := time.Parse(time.RFC3339, timestamp)
	if err != nil {
		return false
	}
	if math.Abs(time.Since(ts).Seconds()) > float64(maxSkewSeconds) {
		return false
	}
	pub, err := ParsePublicKey(delegatePublicKey)
	if err != nil {
		return false
	}
	sigBytes, err := base64.StdEncoding.DecodeString(popSignature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false
	}
	msg := fmt.Sprintf("%s|%s|%s|%s", strings.ToUpper(httpMethod), uriPath, timestamp, tokenID)
	return ed25519.Verify(pub, []byte(msg), sigBytes)
}

// VerifyDelegationChain verifies a CDT chain for signatures, continuity, expiry, and attenuation.
func VerifyDelegationChain(chain []map[string]any, publicKeys map[string]string, requestedAction string) DelegationVerifyResult {
	if len(chain) == 0 {
		return DelegationVerifyResult{Valid: false, Error: "delegation chain is empty", ErrorCode: "CDT_MALFORMED"}
	}
	if len(chain) > MaxCDTChainDepth {
		return DelegationVerifyResult{
			Valid:      false,
			Error:      fmt.Sprintf("chain depth %d exceeds max %d", len(chain), MaxCDTChainDepth),
			ErrorCode:  "CDT_CHAIN_DEPTH_EXCEEDED",
			ChainDepth: len(chain),
		}
	}

	now := time.Now().UTC()
	var prevSubject string
	var parentCaps map[string]bool
	var rootDelegator string

	for i, cdt := range chain {
		issuer, _ := cdt["issuer"].(string)
		if issuer == "" {
			issuer, _ = cdt["delegator"].(string)
		}
		subject, _ := cdt["subject"].(string)
		if subject == "" {
			subject, _ = cdt["delegate"].(string)
		}
		sig, _ := cdt["signature"].(string)
		expStr, _ := cdt["expires_at"].(string)
		if issuer == "" || subject == "" || sig == "" || expStr == "" {
			return DelegationVerifyResult{Valid: false, Error: "malformed CDT fields", ErrorCode: "CDT_MALFORMED", ChainDepth: i + 1}
		}
		if i == 0 {
			rootDelegator = issuer
		} else if issuer != prevSubject {
			return DelegationVerifyResult{Valid: false, Error: "delegation chain discontinuity", ErrorCode: "CDT_CHAIN_BROKEN", ChainDepth: i + 1}
		}

		expTime, err := time.Parse(time.RFC3339, expStr)
		if err != nil || !expTime.After(now) {
			return DelegationVerifyResult{Valid: false, Error: "CDT expired or invalid expires_at", ErrorCode: "CDT_EXPIRED", ChainDepth: i + 1}
		}

		pubStr := publicKeys[issuer]
		if pubStr == "" {
			return DelegationVerifyResult{Valid: false, Error: fmt.Sprintf("public key not found for %s", issuer), ErrorCode: "CDT_UNTRUSTED_ISSUER", ChainDepth: i + 1}
		}
		ok, err := VerifySignature(cdt, sig, pubStr)
		if err != nil || !ok {
			return DelegationVerifyResult{Valid: false, Error: "CDT Ed25519 signature invalid", ErrorCode: "CDT_SIGNATURE_INVALID", ChainDepth: i + 1}
		}

		caps := stringSliceFromAny(cdt["capabilities"])
		if len(caps) == 0 {
			if constraints, ok := cdt["constraints"].(map[string]any); ok {
				caps = stringSliceFromAny(constraints["allowed_capabilities"])
			}
		}
		curCaps := make(map[string]bool, len(caps))
		for _, c := range caps {
			curCaps[c] = true
			if parentCaps != nil && !parentCaps[c] {
				return DelegationVerifyResult{Valid: false, Error: fmt.Sprintf("capability escalation detected: %s", c), ErrorCode: "CDT_PRIVILEGE_ESCALATION", ChainDepth: i + 1}
			}
		}
		parentCaps = curCaps
		prevSubject = subject
	}

	allowedCaps := make([]string, 0, len(parentCaps))
	for c := range parentCaps {
		allowedCaps = append(allowedCaps, c)
	}
	lastActions := stringSliceFromAny(chain[len(chain)-1]["allowed_actions"])
	if requestedAction != "" && len(lastActions) > 0 {
		found := false
		for _, a := range lastActions {
			if a == requestedAction || a == "*" {
				found = true
				break
			}
		}
		if !found {
			return DelegationVerifyResult{
				Valid:         false,
				Error:         fmt.Sprintf("action %q not permitted by CDT allowed_actions", requestedAction),
				ErrorCode:     "CDT_ACTION_DENIED",
				ChainDepth:    len(chain),
				RootDelegator: rootDelegator,
				LeafDelegate:  prevSubject,
			}
		}
	}

	return DelegationVerifyResult{
		Valid:               true,
		ChainDepth:          len(chain),
		RootDelegator:       rootDelegator,
		LeafDelegate:        prevSubject,
		AllowedCapabilities: allowedCaps,
		AllowedActions:      lastActions,
	}
}

// IssueConsentGrant creates and signs a Tier 1 human-to-agent ConsentGrant (CREDUENT-007 Section 12).
func IssueConsentGrant(grantor, grantorPrivateKey, grantorPublicKey, agentID string, scopes []string, ttlSeconds int64) (map[string]any, error) {
	if ttlSeconds <= 0 {
		ttlSeconds = 3600
	}
	now := time.Now().UTC()
	exp := now.Add(time.Duration(ttlSeconds) * time.Second)
	doc := map[string]any{
		"grant_type":         "user_consent",
		"grant_id":           randomHexID(),
		"issued_at":          now.Format(time.RFC3339),
		"expires_at":         exp.Format(time.RFC3339),
		"grantor":            grantor,
		"grantor_public_key": grantorPublicKey,
		"agent_id":           agentID,
		"scopes":             scopes,
	}
	return SignDocument(doc, grantorPrivateKey)
}

// EvaluateEffectiveAuthority computes C_platform intersect S_grant intersect S_cdt.
func EvaluateEffectiveAuthority(platformCapabilities, grantScopes, cdtCapabilities []string) []string {
	grantSet := make(map[string]bool, len(grantScopes))
	for _, s := range grantScopes {
		grantSet[s] = true
	}
	var cdtSet map[string]bool
	if cdtCapabilities != nil {
		cdtSet = make(map[string]bool, len(cdtCapabilities))
		for _, s := range cdtCapabilities {
			cdtSet[s] = true
		}
	}
	seen := make(map[string]bool)
	effective := make([]string, 0)
	for _, c := range platformCapabilities {
		if !grantSet[c] {
			continue
		}
		if cdtSet != nil && !cdtSet[c] {
			continue
		}
		if !seen[c] {
			seen[c] = true
			effective = append(effective, c)
		}
	}
	return effective
}

// VerifyTwoTierDelegation verifies Tier 1 ConsentGrant + optional Tier 2 CDT chain and computes Effective Authority.
func VerifyTwoTierDelegation(consentGrant map[string]any, platformCapabilities []string, cdtChain []map[string]any, trustedKeys map[string]string, requiredCapability string) TwoTierDelegationResult {
	grantType, _ := consentGrant["grant_type"].(string)
	grantor, _ := consentGrant["grantor"].(string)
	grantorPub, _ := consentGrant["grantor_public_key"].(string)
	agentID, _ := consentGrant["agent_id"].(string)
	expStr, _ := consentGrant["expires_at"].(string)
	sig, _ := consentGrant["signature"].(string)

	if grantType != "user_consent" || grantor == "" || grantorPub == "" || agentID == "" || expStr == "" || sig == "" {
		return TwoTierDelegationResult{Valid: false, Error: "Malformed ConsentGrant", ErrorCode: "GRANT_MALFORMED"}
	}
	expTime, err := time.Parse(time.RFC3339, expStr)
	if err != nil || !expTime.After(time.Now().UTC()) {
		return TwoTierDelegationResult{Valid: false, Error: "ConsentGrant expired", ErrorCode: "GRANT_EXPIRED"}
	}
	ok, err := VerifySignature(consentGrant, sig, grantorPub)
	if err != nil || !ok {
		return TwoTierDelegationResult{Valid: false, Error: "ConsentGrant signature invalid", ErrorCode: "GRANT_SIGNATURE_INVALID"}
	}

	var cdtCaps []string
	leafDelegate := agentID
	depth := 0
	if len(cdtChain) > 0 {
		rootIss, _ := cdtChain[0]["issuer"].(string)
		if rootIss == "" {
			rootIss, _ = cdtChain[0]["delegator"].(string)
		}
		if rootIss != agentID {
			return TwoTierDelegationResult{
				Valid:     false,
				Error:     "Tier 2 CDT root issuer does not match ConsentGrant agent_id",
				ErrorCode: "GRANT_AGENT_MISMATCH",
			}
		}
		chainRes := VerifyDelegationChain(cdtChain, trustedKeys, "")
		if !chainRes.Valid {
			return TwoTierDelegationResult{
				Valid:      false,
				Error:      chainRes.Error,
				ErrorCode:  chainRes.ErrorCode,
				ChainDepth: chainRes.ChainDepth,
			}
		}
		cdtCaps = chainRes.AllowedCapabilities
		leafDelegate = chainRes.LeafDelegate
		depth = chainRes.ChainDepth
	}

	grantScopes := stringSliceFromAny(consentGrant["scopes"])
	effective := EvaluateEffectiveAuthority(platformCapabilities, grantScopes, cdtCaps)
	if requiredCapability != "" {
		found := false
		for _, c := range effective {
			if c == requiredCapability {
				found = true
				break
			}
		}
		if !found {
			return TwoTierDelegationResult{
				Valid:              false,
				Error:              fmt.Sprintf("Required capability %q absent from Effective Authority", requiredCapability),
				ErrorCode:          "INSUFFICIENT_EFFECTIVE_AUTHORITY",
				Grantor:            grantor,
				AgentID:            agentID,
				LeafDelegate:       leafDelegate,
				EffectiveAuthority: effective,
				ChainDepth:         depth,
			}
		}
	}

	return TwoTierDelegationResult{
		Valid:              true,
		Grantor:            grantor,
		AgentID:            agentID,
		LeafDelegate:       leafDelegate,
		EffectiveAuthority: effective,
		ChainDepth:         depth,
	}
}

