package gateway_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/idevsec/creduent-go/v2"
	"github.com/idevsec/creduent-go/v2/gateway"
)

func TestZeroTrustGatewayMiddleware(t *testing.T) {
	orch := creduent.GenerateKeys()
	sub := creduent.GenerateKeys()
	orchURI := "creduent://acme.com/orchestrator"
	subURI := "creduent://acme.com/subagent"

	cdt, err := creduent.SignDelegation(
		orchURI,
		subURI,
		[]string{"invoice.read"},
		[]string{"invoice.read"},
		orch.PrivateKey,
		300,
	)
	if err != nil {
		t.Fatalf("SignDelegation: %v", err)
	}
	cdtBytes, _ := json.Marshal(cdt)

	targetURL := "https://gateway.acme.com/v1/tools"
	body := []byte(`{"tool":"invoice.read"}`)
	sigHeaders, err := creduent.SignHTTPRequest("POST", targetURL, sub.PrivateKey, subURI, creduent.SignHTTPRequestOptions{
		Body: body,
	})
	if err != nil {
		t.Fatalf("SignHTTPRequest: %v", err)
	}

	mw := gateway.Middleware(gateway.Config{
		Policy: creduent.AgentPolicyObject{
			PolicyID:             "gw-1",
			Version:              "1.0",
			DefaultEffect:        creduent.DecisionDeny,
			RequireHTTPSignature: true,
			RequireDelegation:    true,
			MinTrustLevel:        "verified",
			AllowedNamespaces:    []string{"acme.com"},
			Rules: []creduent.PolicyRule{
				{
					ID:                   "allow-invoice-read",
					Effect:               creduent.DecisionAllow,
					Actions:              []string{"invoice.read"},
					RequiredCapabilities: []string{"invoice.read"},
				},
			},
		},
		TrustedPublicKeys: map[string]string{
			orchURI: orch.PublicKey,
			subURI:  sub.PublicKey,
		},
		RateLimiter: creduent.NewIdentityRateLimiter(5, 100, 500),
		APIKeyBroker: func(_ string, caps []string) string {
			for _, c := range caps {
				if c == "invoice.read" {
					return "sk-scoped-ro-123"
				}
			}
			return ""
		},
	})

	var gotAuth, gotAgent string
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAgent = r.Header.Get("X-Creduent-Verified-Agent")
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, targetURL, bytes.NewReader(body))
	for k, v := range sigHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set("X-Creduent-CDT", base64.StdEncoding.EncodeToString(cdtBytes))
	req.Header.Set("X-Creduent-Action", "invoice.read")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}
	if gotAuth != "Bearer sk-scoped-ro-123" || gotAgent != subURI {
		t.Fatalf("unexpected forwarded headers: auth=%q agent=%q", gotAuth, gotAgent)
	}

	// Missing signatures should return 401
	unauthReq := httptest.NewRequest(http.MethodPost, targetURL, bytes.NewReader(body))
	unauthRR := httptest.NewRecorder()
	handler.ServeHTTP(unauthRR, unauthReq)
	if unauthRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unsigned request, got %d", unauthRR.Code)
	}
}

