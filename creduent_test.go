package creduent_test

import (
	"testing"

	"github.com/idevsec/creduent-go/v2"
)

func TestCryptoVerifyAndHardening(t *testing.T) {
	kp1 := creduent.GenerateKeys()
	kp2 := creduent.GenerateKeys()

	nextHash, err := creduent.ComputeNextKeyHash(kp2.PublicKey)
	if err != nil {
		t.Fatalf("ComputeNextKeyHash: %v", err)
	}
	if !creduent.VerifyKeyRotation(nextHash, kp2.PublicKey).Valid {
		t.Fatal("expected VerifyKeyRotation to pass")
	}

	tools := []map[string]any{{"name": "invoice_read", "description": "Read invoice"}}
	toolHash, err := creduent.ComputeToolSchemaHash(tools)
	if err != nil {
		t.Fatalf("ComputeToolSchemaHash: %v", err)
	}

	signed, err := creduent.SignDocument(map[string]any{
		"version":          "1.1",
		"agent_id":         "creduent://acme.com/orchestrator",
		"owner":            "mailto:ops@acme.com",
		"public_key":       kp1.PublicKey,
		"capabilities":     []string{"invoice.read"},
		"tool_schema_hash": toolHash,
		"next_key_hash":    nextHash,
	}, kp1.PrivateKey)
	if err != nil {
		t.Fatalf("SignDocument: %v", err)
	}

	res := creduent.VerifyDocument(signed, "creduent://acme.com/orchestrator")
	if !res.Valid {
		t.Fatalf("expected valid document, got: %s", res.Reason)
	}
	if !creduent.VerifyToolSchemaPin(signed, tools).Valid {
		t.Fatal("expected tool schema pin to pass")
	}
	if creduent.VerifyToolSchemaPin(signed, []map[string]any{{"name": "admin_drop"}}).Valid {
		t.Fatal("expected rug-pull tool schema pin to fail")
	}

	if _, _, err := creduent.ValidateAgentURI("creduent://acme.com/../etc/passwd"); err == nil {
		t.Fatal("expected path traversal rejection")
	}
	if _, err := creduent.AssertSafeTargetURL("http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Fatal("expected SSRF metadata IP to be blocked")
	}
	if _, err := creduent.AssertSafeTargetURL("https://8.8.8.8/health"); err != nil {
		t.Fatalf("expected public IP URL to be allowed, got: %v", err)
	}
}

func TestDelegationTwoTierAndPoP(t *testing.T) {
	user := creduent.GenerateKeys()
	orch := creduent.GenerateKeys()
	sub := creduent.GenerateKeys()

	grant, err := creduent.IssueConsentGrant(
		"mailto:alice@acme.com",
		user.PrivateKey,
		user.PublicKey,
		"creduent://acme.com/orchestrator",
		[]string{"invoice.read", "admin.delete"},
		300,
	)
	if err != nil {
		t.Fatalf("IssueConsentGrant: %v", err)
	}

	cdt, err := creduent.SignDelegation(
		"creduent://acme.com/orchestrator",
		"creduent://acme.com/subagent",
		[]string{"invoice.read", "audit.log"},
		[]string{"invoice.read"},
		orch.PrivateKey,
		300,
	)
	if err != nil {
		t.Fatalf("SignDelegation: %v", err)
	}

	popSig, popTS, err := creduent.SignPoPHeader(sub.PrivateKey, "POST", "/v1/tools", cdt["token_id"].(string), "")
	if err != nil {
		t.Fatalf("SignPoPHeader: %v", err)
	}
	if !creduent.VerifyPoPHeader(popSig, popTS, sub.PublicKey, "POST", "/v1/tools", cdt["token_id"].(string), 60) {
		t.Fatal("expected VerifyPoPHeader to pass")
	}

	res := creduent.VerifyTwoTierDelegation(
		grant,
		[]string{"invoice.read", "audit.log"},
		[]map[string]any{cdt},
		map[string]string{"creduent://acme.com/orchestrator": orch.PublicKey},
		"invoice.read",
	)
	if !res.Valid {
		t.Fatalf("expected TwoTierDelegation valid, got: %s (%s)", res.Error, res.ErrorCode)
	}
	if len(res.EffectiveAuthority) != 1 || res.EffectiveAuthority[0] != "invoice.read" {
		t.Fatalf("unexpected effective authority: %v", res.EffectiveAuthority)
	}
}

func TestAdmissionSandboxAndPolicy(t *testing.T) {
	kp := creduent.GenerateKeys()
	signed, _ := creduent.SignDocument(map[string]any{
		"version":      "1.1",
		"agent_id":     "creduent://acme.com/worker",
		"owner":        "mailto:ops@acme.com",
		"public_key":   kp.PublicKey,
		"capabilities": []string{"invoice.read"},
	}, kp.PrivateKey)

	adm := creduent.EvaluateAdmission(creduent.AdmissionRequest{
		Agent:              signed,
		ToolName:           "invoice.read",
		ReversibilityClass: "read-only",
		IsRegistryBound:    true,
	})
	if adm.Decision != creduent.DecisionAllow {
		t.Fatalf("expected allow, got %s (%s)", adm.Decision, adm.Reason)
	}

	sb := creduent.EvaluateSandboxCall(creduent.SandboxCallRequest{
		Agent:              signed,
		ExpectedAgentID:    "creduent://acme.com/worker",
		ToolName:           "invoice.read",
		ReversibilityClass: "read-only",
		OutboundURL:        "http://127.0.0.1:8080/internal",
		IsRegistryBound:    true,
	})
	if sb.Decision != creduent.DecisionDeny || sb.SSRFSafe {
		t.Fatal("expected SSRF loopback to be denied")
	}

	policy := creduent.AgentPolicyObject{
		PolicyID:             "apo-1",
		Version:              "1.0",
		DefaultEffect:        creduent.DecisionDeny,
		RequireHTTPSignature: true,
		RequireDelegation:    true,
		MinTrustLevel:        "verified",
		AllowedNamespaces:    []string{"acme.com"},
		Rules: []creduent.PolicyRule{
			{
				ID:                   "allow-read",
				Effect:               creduent.DecisionAllow,
				Actions:              []string{"invoice.*"},
				RequiredCapabilities: []string{"invoice.read"},
				MaxReversibility:     "read-only",
			},
		},
	}
	dec := creduent.EvaluatePolicy(policy, creduent.PolicyContext{
		AgentID:               "creduent://acme.com/worker",
		Action:                "invoice.read",
		Method:                "POST",
		TrustLevel:            "verified",
		HTTPSignatureValid:    true,
		DelegationValid:       true,
		EffectiveCapabilities: []string{"invoice.read"},
		Reversibility:         "read-only",
	})
	if dec.Decision != creduent.DecisionAllow || dec.MatchedRuleID != "allow-read" {
		t.Fatalf("unexpected policy decision: %+v", dec)
	}
}

func TestHTTPSignaturesAndOAuthBridge(t *testing.T) {
	kp := creduent.GenerateKeys()
	keyid := "creduent://acme.com/orchestrator"
	url := "https://mcp.acme.com/v1/tools"
	body := []byte(`{"tool":"invoice.read"}`)

	hdrs, err := creduent.SignHTTPRequest("POST", url, kp.PrivateKey, keyid, creduent.SignHTTPRequestOptions{
		Body: body,
	})
	if err != nil {
		t.Fatalf("SignHTTPRequest: %v", err)
	}
	seen := make(map[string]bool)
	vRes := creduent.VerifyHTTPRequest("POST", url, hdrs, creduent.VerifyHTTPRequestOptions{
		Body:              body,
		TrustedPublicKeys: map[string]string{keyid: kp.PublicKey},
		SeenNonces:        seen,
	})
	if !vRes.Valid {
		t.Fatalf("VerifyHTTPRequest failed: %s (%s)", vRes.Error, vRes.ErrorCode)
	}
	replay := creduent.VerifyHTTPRequest("POST", url, hdrs, creduent.VerifyHTTPRequestOptions{
		Body:              body,
		TrustedPublicKeys: map[string]string{keyid: kp.PublicKey},
		SeenNonces:        seen,
	})
	if replay.Valid || replay.ErrorCode != "HTTP_SIG_REPLAY" {
		t.Fatalf("expected HTTP_SIG_REPLAY, got %+v", replay)
	}

	jwt, err := creduent.IssueEnterpriseJWT(
		"https://creduent.idevsec.com",
		"mailto:alice@acme.com",
		"https://api.enterprise.internal",
		[]string{"invoice.read"},
		kp.PrivateKey,
		keyid,
		[]string{"creduent://acme.com/orchestrator", "creduent://acme.com/subagent"},
		300,
		0,
	)
	if err != nil {
		t.Fatalf("IssueEnterpriseJWT: %v", err)
	}
	jRes := creduent.VerifyEnterpriseJWT(jwt, kp.PublicKey, "https://api.enterprise.internal", "https://creduent.idevsec.com", 0)
	if !jRes.Valid || len(jRes.ActorChain) != 2 {
		t.Fatalf("unexpected VerifyEnterpriseJWT result: %+v", jRes)
	}

	cimd, err := creduent.ExportCIMDMetadata(keyid, "https://acme.com/.well-known/creduent-oauth.json", "Acme", kp.PublicKey, nil, []string{"invoice.read"})
	if err != nil || cimd["token_endpoint_auth_method"] != "private_key_jwt" {
		t.Fatalf("ExportCIMDMetadata failed: %v", err)
	}
	if td, _, err := creduent.ValidateSPIFFEID("spiffe://acme.com/ns/prod/sa/agent"); err != nil || td != "acme.com" {
		t.Fatalf("ValidateSPIFFEID failed: %v", err)
	}
}

func TestRegistryModulesAndIBRL(t *testing.T) {
	kp := creduent.GenerateKeys()

	sl, err := creduent.EncodeStatusList("default", []int{42}, 1024, kp.PrivateKey)
	if err != nil {
		t.Fatalf("EncodeStatusList: %v", err)
	}
	if !creduent.CheckStatusList(sl, 42, kp.PublicKey).Revoked {
		t.Fatal("expected index 42 revoked")
	}
	if creduent.CheckStatusList(sl, 7, kp.PublicKey).Revoked {
		t.Fatal("expected index 7 not revoked")
	}

	att := map[string]any{
		"agent_id":     "creduent://acme.com/worker",
		"domain":       "acme.com",
		"owner":        "mailto:ops@acme.com",
		"level":        "verified",
		"endpoint":     "https://acme.com/mcp",
		"public_key":   kp.PublicKey,
		"capabilities": []string{"invoice.read"},
	}
	vc, err := creduent.ExportVerifiableCredential(att, creduent.DefaultRootRegistryID, kp.PrivateKey)
	if err != nil {
		t.Fatalf("ExportVerifiableCredential: %v", err)
	}
	if !creduent.VerifyVerifiableCredential(vc, kp.PublicKey).Valid {
		t.Fatal("expected VC valid")
	}

	ephKeys := creduent.GenerateKeys()
	ptr, err := creduent.CreateEphemeralPointer("creduent://acme.com/worker", kp.PrivateKey, "task-1", ephKeys.PublicKey, []string{"invoice.read"}, 60)
	if err != nil {
		t.Fatalf("CreateEphemeralPointer: %v", err)
	}
	if !creduent.VerifyEphemeralPointer(ptr, kp.PublicKey).Valid {
		t.Fatal("expected ephemeral pointer valid")
	}

	if creduent.ExportAgentFacts(att, "nanda")["id"] != "creduent://acme.com/worker" {
		t.Fatal("unexpected NANDA facts")
	}
	if creduent.ExportAgentFacts(att, "oasf")["schema_version"] != "1.0.0" {
		t.Fatal("unexpected OASF facts")
	}
	did := creduent.AgentToDID("creduent://acme.com/worker", "creduent", "acme.com")
	if creduent.DIDToAgent(did) != "creduent://acme.com/worker" {
		t.Fatalf("DID roundtrip failed: %s", did)
	}
	if creduent.ProjectLeastDisclosure(att).AgentID != "creduent://acme.com/worker" {
		t.Fatal("ProjectLeastDisclosure failed")
	}

	rootAtt, _ := creduent.SignDocument(map[string]any{"registry_id": "creduent://node.acme.com/reg", "public_key": kp.PublicKey}, kp.PrivateKey)
	agentAtt, _ := creduent.SignDocument(map[string]any{"agent_id": "creduent://acme.com/worker"}, kp.PrivateKey)
	fed := creduent.VerifyFederatedAttestation(kp.PublicKey, map[string]any{"registry_id": "creduent://node.acme.com/reg", "public_key": kp.PublicKey, "root_attestation": rootAtt}, agentAtt)
	if !fed.Valid {
		t.Fatalf("VerifyFederatedAttestation failed: %s", fed.Reason)
	}

	rl := creduent.NewIdentityRateLimiter(1, 5, 10)
	if ok, _ := rl.Allow("1.2.3.4", "unverified"); !ok {
		t.Fatal("expected first anonymous request allowed")
	}
	if ok, _ := rl.Allow("1.2.3.4", "unverified"); ok {
		t.Fatal("expected second anonymous request rate-limited")
	}
}

