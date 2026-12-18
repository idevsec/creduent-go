package main

import (
	"fmt"
	"net/http"

	"github.com/idevsec/creduent-go/v2"
	"github.com/idevsec/creduent-go/v2/gateway"
)

func main() {
	kp := creduent.GenerateKeys()
	mw := gateway.Middleware(gateway.Config{
		Policy: creduent.AgentPolicyObject{
			PolicyID:             "demo-apo",
			Version:              "1.0",
			DefaultEffect:        creduent.DecisionDeny,
			RequireHTTPSignature: true,
			MinTrustLevel:        "verified",
			Rules: []creduent.PolicyRule{
				{ID: "allow-tools", Effect: creduent.DecisionAllow, Actions: []string{"*"}},
			},
		},
		TrustedPublicKeys: map[string]string{
			"creduent://acme.com/orchestrator": kp.PublicKey,
		},
	})

	mux := http.NewServeMux()
	mux.Handle("/v1/tools", mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "verified agent: %s\n", r.Header.Get("X-Creduent-Verified-Agent"))
	})))
	fmt.Println("Creduent Go Gateway demo handler initialized.")
}

