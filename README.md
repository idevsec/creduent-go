# Creduent Go SDK (`creduent-go`)

The official pure-stdlib Go SDK for the [Creduent Open Protocol](https://github.com/idevsec/creduent): cryptographic AI agent identity, capability delegation, policy enforcement, wire-level HTTP message signatures, and zero-trust gateway middleware.

## Features

- **Zero External Dependencies**: Uses Go 1.24 standard library (`crypto/ed25519`, `crypto/sha256`, `encoding/json`, `net/http`, `net/netip`).
- **Core Identity & Verification (`CREDUENT-001`, `CREDUENT-004`)**: Ed25519 keypairs (`ed25519:<base64>`), RFC 8785 JCS canonicalization, key pre-rotation (`next_key_hash`), `tool_schema_hash` pinning, path-traversal protection, and SSRF IP-pinning (`AssertSafeTargetURL`).
- **Delegation & Two-Issuer Authority (`CREDUENT-007`)**: CDT signing/verification, Proof-of-Possession (`PoP`) headers, Tier 1 human `ConsentGrant`, and `EvaluateEffectiveAuthority` (`C_platform intersect S_grant intersect S_cdt`).
- **Admission, Sandbox & Policy (`CREDUENT-014`)**: `EvaluateAdmission`, `EvaluateSandboxCall`, and sub-10us in-process `AgentPolicyObject` (`EvaluatePolicy`).
- **Wire-Level HTTP Message Signatures (`CREDUENT-015`)**: RFC 9421 + RFC 9530 `Content-Digest` signing/verification with `creduent://` `keyid` and anti-replay protection.
- **OAuth 2.0 Token Exchange & CIMD (`CREDUENT-016`)**: RFC 8693 `EdDSA` JWT issuance/verification with nested `act` delegation claims, `ExportCIMDMetadata`, and `spiffe://` workload-identity hook.
- **Registry & Interoperability**: `StatusList` (`CREDUENT-010`), `W3C VC v2.0` (`CREDUENT-011`), `Discovery` (`CREDUENT-012`), `Ephemeral Pointers` (`CREDUENT-013`), `NANDA`/`OASF` `ExportAgentFacts`, `Federation` (`CREDUENT-005`), `IBRL` (`CREDUENT-008`), `DID` (`did:creduent` / `did:web`).
- **Zero-Trust Gateway Middleware (`gateway`)**: Idiomatic `net/http` middleware combining `CREDUENT-015`, `CREDUENT-007`, `CREDUENT-014`, and `IBRL` for Kubernetes, Envoy `ext_authz`, and `mcp-go` servers.

## Quick Start

```bash
go get github.com/idevsec/creduent-go/v2@v2.9.0
```

```go
package main

import (
	"fmt"
	"github.com/idevsec/creduent-go/v2"
)

func main() {
	kp := creduent.GenerateKeys()
	signed, _ := creduent.SignDocument(map[string]any{
		"version":      "1.1",
		"agent_id":     "creduent://acme.com/orchestrator",
		"owner":        "mailto:ops@acme.com",
		"public_key":   kp.PublicKey,
		"capabilities": []string{"invoice.read"},
	}, kp.PrivateKey)
	res := creduent.VerifyDocument(signed, "")
	fmt.Println("Valid:", res.Valid)
}
```

## Verification

```bash
go vet ./...
go test -v ./...
```

## License

Apache License 2.0. See [LICENSE](LICENSE).

