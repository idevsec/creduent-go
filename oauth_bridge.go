package creduent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

const (
	RFC8693GrantType           = "urn:ietf:params:oauth:grant-type:token-exchange"
	CreduentCDTTokenType       = "urn:creduent:params:oauth:token-type:cdt"
	CreduentConsentGrantType   = "urn:creduent:params:oauth:token-type:consent-grant"
	OAuthAccessTokenType       = "urn:ietf:params:oauth:token-type:access_token"
	SPIFFEWorkloadTokenType    = "urn:ietf:params:oauth:token-type:spiffe"
)

// EnterpriseJWTResult contains the verification outcome of VerifyEnterpriseJWT.
type EnterpriseJWTResult struct {
	Valid      bool           `json:"valid"`
	Claims     map[string]any `json:"claims,omitempty"`
	Subject    string         `json:"subject,omitempty"`
	Scopes     []string       `json:"scopes,omitempty"`
	ActorChain []string       `json:"actor_chain,omitempty"`
	Error      string         `json:"error,omitempty"`
	ErrorCode  string         `json:"error_code,omitempty"`
}

// BuildActorClaim constructs a nested RFC 8693 Section 4.1 `act` claim from an ordered actor chain.
func BuildActorClaim(actorChain []string) map[string]any {
	var cleaned []string
	for _, a := range actorChain {
		if a != "" {
			cleaned = append(cleaned, a)
		}
	}
	if len(cleaned) == 0 {
		return nil
	}
	node := map[string]any{"sub": cleaned[len(cleaned)-1]}
	for i := len(cleaned) - 2; i >= 0; i-- {
		node = map[string]any{"sub": cleaned[i], "act": node}
	}
	return node
}

func flattenActorClaim(act any) []string {
	var chain []string
	cur, _ := act.(map[string]any)
	for cur != nil {
		sub, ok := cur["sub"].(string)
		if !ok {
			break
		}
		chain = append(chain, sub)
		cur, _ = cur["act"].(map[string]any)
	}
	return chain
}

// ValidateSPIFFEID validates a spiffe://<trust-domain>/<workload-path> workload identity URI.
func ValidateSPIFFEID(spiffeID string) (string, string, error) {
	u, err := url.Parse(strings.TrimSpace(spiffeID))
	if err != nil || u.Scheme != "spiffe" || u.Host == "" {
		return "", "", newErr("INVALID_SPIFFE_ID", "expected spiffe://<trust-domain>/<workload-path>")
	}
	if strings.Contains(u.Path, "..") {
		return "", "", newErr("PATH_TRAVERSAL", "path traversal rejected in SPIFFE ID")
	}
	return u.Host, strings.TrimPrefix(u.Path, "/"), nil
}

// BuildTokenExchangeRequest builds an RFC 8693 OAuth 2.0 Token Exchange payload.
func BuildTokenExchangeRequest(subjectToken, subjectTokenType, actorToken, resource, audience string, scopes []string) map[string]string {
	if subjectTokenType == "" {
		subjectTokenType = CreduentCDTTokenType
	}
	req := map[string]string{
		"grant_type":           RFC8693GrantType,
		"subject_token":        subjectToken,
		"subject_token_type":   subjectTokenType,
		"requested_token_type": OAuthAccessTokenType,
	}
	if actorToken != "" {
		req["actor_token"] = actorToken
		req["actor_token_type"] = CreduentCDTTokenType
	}
	if resource != "" {
		req["resource"] = resource
	}
	if audience != "" {
		req["audience"] = audience
	}
	if len(scopes) > 0 {
		req["scope"] = strings.Join(scopes, " ")
	}
	return req
}

// IssueEnterpriseJWT issues an RFC 8693 EdDSA (Ed25519) enterprise JWT with optional nested `act` claims.
func IssueEnterpriseJWT(issuer, subject, audience string, scopes []string, privateKey, kid string, actorChain []string, ttlSeconds, now int64) (string, error) {
	priv, err := ParsePrivateKey(privateKey)
	if err != nil {
		return "", err
	}
	issuedAt := now
	if issuedAt == 0 {
		issuedAt = time.Now().Unix()
	}
	if ttlSeconds <= 0 {
		ttlSeconds = 300
	}
	header := map[string]any{"alg": "EdDSA", "typ": "JWT"}
	if kid != "" {
		header["kid"] = kid
	}
	claims := map[string]any{
		"iss":   issuer,
		"sub":   subject,
		"aud":   audience,
		"scope": strings.Join(scopes, " "),
		"iat":   issuedAt,
		"exp":   issuedAt + ttlSeconds,
		"jti":   randomHexID(),
	}
	if act := BuildActorClaim(actorChain); act != nil {
		claims["act"] = act
	}

	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyEnterpriseJWT verifies an RFC 8693 EdDSA enterprise JWT and extracts subject, scopes, and `act` chain.
func VerifyEnterpriseJWT(token, publicKey, expectedAudience, expectedIssuer string, now int64) EnterpriseJWTResult {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return EnterpriseJWTResult{Valid: false, Error: "Malformed JWT.", ErrorCode: "JWT_MALFORMED"}
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	cb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sb, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return EnterpriseJWTResult{Valid: false, Error: "Failed to decode JWT segments.", ErrorCode: "JWT_MALFORMED"}
	}
	var header, claims map[string]any
	if json.Unmarshal(hb, &header) != nil || json.Unmarshal(cb, &claims) != nil {
		return EnterpriseJWTResult{Valid: false, Error: "Invalid JSON in JWT.", ErrorCode: "JWT_MALFORMED"}
	}
	if header["alg"] != "EdDSA" {
		return EnterpriseJWTResult{Valid: false, Error: "Unsupported JWT alg; expected EdDSA.", ErrorCode: "JWT_MALFORMED"}
	}

	pub, err := ParsePublicKey(publicKey)
	if err != nil {
		return EnterpriseJWTResult{Valid: false, Error: err.Error(), ErrorCode: "JWT_SIGNATURE_INVALID"}
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sb) {
		return EnterpriseJWTResult{Valid: false, Error: "JWT EdDSA signature invalid.", ErrorCode: "JWT_SIGNATURE_INVALID"}
	}

	nowTS := now
	if nowTS == 0 {
		nowTS = time.Now().Unix()
	}
	expFloat, ok := claims["exp"].(float64)
	if !ok || nowTS > int64(expFloat) {
		return EnterpriseJWTResult{Valid: false, Error: "JWT expired.", ErrorCode: "JWT_EXPIRED"}
	}
	if expectedIssuer != "" && claims["iss"] != expectedIssuer {
		return EnterpriseJWTResult{Valid: false, Error: "JWT issuer mismatch.", ErrorCode: "JWT_ISSUER_MISMATCH"}
	}
	if expectedAudience != "" && claims["aud"] != expectedAudience {
		return EnterpriseJWTResult{Valid: false, Error: "JWT audience mismatch.", ErrorCode: "JWT_AUDIENCE_MISMATCH"}
	}

	scopeStr, _ := claims["scope"].(string)
	sub, _ := claims["sub"].(string)
	return EnterpriseJWTResult{
		Valid:      true,
		Claims:     claims,
		Subject:    sub,
		Scopes:     strings.Fields(scopeStr),
		ActorChain: flattenActorClaim(claims["act"]),
	}
}

// ExportCIMDMetadata projects a Creduent identity into an OAuth Client ID Metadata Document (CIMD).
func ExportCIMDMetadata(creduentURI, clientID, clientName, publicKey string, redirectURIs, scopes []string) (map[string]any, error) {
	pub, err := ParsePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	clientURI := clientID
	if u, err := url.Parse(clientID); err == nil && u.Scheme != "" && u.Host != "" {
		clientURI = u.Scheme + "://" + u.Host
	}
	return map[string]any{
		"client_id":                  clientID,
		"client_name":                clientName,
		"client_uri":                 clientURI,
		"creduent_uri":               creduentURI,
		"redirect_uris":              redirectURIs,
		"grant_types":                []string{"authorization_code", RFC8693GrantType},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "private_key_jwt",
		"scope":                      strings.Join(scopes, " "),
		"jwks": map[string]any{
			"keys": []map[string]any{
				{
					"kty": "OKP",
					"crv": "Ed25519",
					"use": "sig",
					"alg": "EdDSA",
					"kid": creduentURI,
					"x":   base64.RawURLEncoding.EncodeToString(pub),
				},
			},
		},
	}, nil
}

