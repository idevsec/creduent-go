# Security Policy

We take the security of `github.com/idevsec/creduent-go` and the cryptographic integrity of the Creduent Protocol seriously.

---

## Supported Versions

Only the latest release of the Creduent Go SDK is actively supported with security patches and enhancements.

| Version | Supported |
| ------- | --------- |
| 2.9.x   | Yes       |
| < 2.9.0 | No        |

---

## Security Guarantees

- **Pure Go Standard Library:** Zero external runtime dependencies, using `crypto/ed25519`, `crypto/sha256`, and `net/netip`.
- **Decentralized, Local Verification:** Ed25519 signature verification, RFC 8785 JCS canonicalization, RFC 9421 HTTP message signatures, and APO policy evaluation run locally in-process.

---

## Reporting a Vulnerability

If you discover a security vulnerability within `creduent-go` (e.g., signature bypasses, JCS canonicalization flaws, SSRF bypasses, or replay-protection gaps), please report it responsibly:

1. Do NOT open a public GitHub issue detailing the vulnerability.
2. Email your findings and a proof-of-concept (PoC) directly to `security@idevsec.com`.
3. Allow the maintainers time to analyze, reproduce, and release a patch before disclosing details publicly.
