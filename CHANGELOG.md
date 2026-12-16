# Changelog

## v2.9.0

- Initial release of `github.com/idevsec/creduent-go` (pure Go stdlib, Apache-2.0).
- Added core cryptography (`crypto.go`), verification & SSRF guard (`verify.go`), `CREDUENT-007` CDT/PoP + Two-Tier Delegation (`delegation.go`), `EvaluateAdmission` (`admission.go`), and `EvaluateSandboxCall` (`sandbox.go`).
- Added `CREDUENT-014` in-process policy evaluator (`policy.go`), `CREDUENT-015` RFC 9421 HTTP message signatures (`http_signatures.go`), `CREDUENT-016` RFC 8693 JWT & CIMD bridge (`oauth_bridge.go`).
- Added `statuslist.go`, `vc.go`, `discovery.go`, `ephemeral.go`, `facts.go`, `federation.go`, `ibrl.go`, `did.go`, and `gateway/middleware.go`.

