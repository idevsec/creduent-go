package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/idevsec/creduent-go/v2"
)

// Config configures the Zero-Trust net/http Gateway middleware.
type Config struct {
	Policy            creduent.AgentPolicyObject
	TrustedPublicKeys map[string]string
	TrustLevels       map[string]string
	RateLimiter       *creduent.IdentityRateLimiter
	ActionExtractor   func(r *http.Request) string
	APIKeyBroker      func(agentID string, scopedCaps []string) string
}

// Middleware enforces CREDUENT-015 RFC 9421 HTTP signatures, CREDUENT-007 CDT/PoP,
// CREDUENT-014 APO policy evaluation, IBRL rate limiting, and dynamic API key scoping.
func Middleware(cfg Config) func(http.Handler) http.Handler {
	var nonceMu sync.Mutex
	seenNonces := make(map[string]bool)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var bodyBytes []byte
			if r.Body != nil {
				b, err := io.ReadAll(r.Body)
				if err != nil {
					writeJSONError(w, http.StatusBadRequest, "INVALID_BODY", "failed to read request body")
					return
				}
				bodyBytes = b
				r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			}

			flatHeaders := make(map[string]string, len(r.Header))
			for k, vals := range r.Header {
				if len(vals) > 0 {
					flatHeaders[k] = vals[0]
				}
			}

			scheme := "https"
			if r.TLS == nil && r.URL.Scheme != "" {
				scheme = r.URL.Scheme
			}
			fullURL := r.URL.String()
			if !strings.HasPrefix(fullURL, "http://") && !strings.HasPrefix(fullURL, "https://") {
				host := r.Host
				if host == "" {
					host = "localhost"
				}
				fullURL = scheme + "://" + host + r.URL.RequestURI()
			}

			agentID := r.Header.Get("X-Creduent-Agent")
			httpSigValid := false

			if r.Header.Get("Signature-Input") != "" || r.Header.Get("Signature") != "" || cfg.Policy.RequireHTTPSignature {
				nonceMu.Lock()
				sigRes := creduent.VerifyHTTPRequest(r.Method, fullURL, flatHeaders, creduent.VerifyHTTPRequestOptions{
					Body:              bodyBytes,
					TrustedPublicKeys: cfg.TrustedPublicKeys,
					SeenNonces:        seenNonces,
				})
				nonceMu.Unlock()
				if !sigRes.Valid {
					writeJSONError(w, http.StatusUnauthorized, sigRes.ErrorCode, sigRes.Error)
					return
				}
				httpSigValid = true
				if sigRes.KeyID != "" {
					agentID = sigRes.KeyID
				}
			}

			action := r.Header.Get("X-Creduent-Action")
			if cfg.ActionExtractor != nil {
				action = cfg.ActionExtractor(r)
			}
			if action == "" {
				action = r.URL.Path
			}

			delegationValid := false
			var scopedCaps []string
			if cdtRaw := strings.TrimSpace(r.Header.Get("X-Creduent-CDT")); cdtRaw != "" || cfg.Policy.RequireDelegation {
				if cdtRaw == "" {
					writeJSONError(w, http.StatusUnauthorized, "POLICY_DELEGATION_REQUIRED", "Missing X-Creduent-CDT header")
					return
				}
				chain, err := parseCDTHeader(cdtRaw)
				if err != nil {
					writeJSONError(w, http.StatusBadRequest, "CDT_MALFORMED", "Malformed X-Creduent-CDT header")
					return
				}
				delRes := creduent.VerifyDelegationChain(chain, cfg.TrustedPublicKeys, action)
				if !delRes.Valid {
					writeJSONError(w, http.StatusForbidden, delRes.ErrorCode, delRes.Error)
					return
				}
				delegationValid = true
				scopedCaps = delRes.AllowedCapabilities
				if agentID == "" {
					agentID = delRes.LeafDelegate
				}
			}

			trustLevel := "unverified"
			if httpSigValid || delegationValid {
				if lvl, ok := cfg.TrustLevels[agentID]; ok {
					trustLevel = lvl
				} else if httpSigValid {
					trustLevel = "verified"
				}
			}

			if cfg.RateLimiter != nil {
				rateKey := agentID
				if rateKey == "" {
					rateKey = r.RemoteAddr
				}
				if ok, _ := cfg.RateLimiter.Allow(rateKey, trustLevel); !ok {
					writeJSONError(w, http.StatusTooManyRequests, "IBRL_RATE_LIMITED", "Rate limit exceeded")
					return
				}
			}

			decision := creduent.EvaluatePolicy(cfg.Policy, creduent.PolicyContext{
				AgentID:               agentID,
				Action:                action,
				Method:                r.Method,
				TrustLevel:            trustLevel,
				HTTPSignatureValid:    httpSigValid,
				DelegationValid:       delegationValid,
				EffectiveCapabilities: scopedCaps,
				Reversibility:         "read-only",
			})
			if decision.Decision != creduent.DecisionAllow {
				writeJSONError(w, http.StatusForbidden, decision.ReasonCode, decision.Reason)
				return
			}

			if agentID != "" {
				r.Header.Set("X-Creduent-Verified-Agent", agentID)
			}
			r.Header.Set("X-Creduent-Scoped-Capabilities", strings.Join(scopedCaps, ","))
			if cfg.APIKeyBroker != nil {
				if key := cfg.APIKeyBroker(agentID, scopedCaps); key != "" {
					r.Header.Set("Authorization", "Bearer "+key)
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func parseCDTHeader(raw string) ([]map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		decoded, err := base64.StdEncoding.DecodeString(trimmed)
		if err != nil {
			return nil, err
		}
		trimmed = string(decoded)
	}
	if strings.HasPrefix(trimmed, "[") {
		var chain []map[string]any
		if err := json.Unmarshal([]byte(trimmed), &chain); err != nil {
			return nil, err
		}
		return chain, nil
	}
	var single map[string]any
	if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
		return nil, err
	}
	return []map[string]any{single}, nil
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": msg,
	})
}

