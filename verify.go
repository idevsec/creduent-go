package creduent

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var sha256PrefixedRe = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// AssertSafeTargetURL validates that rawURL is HTTPS/HTTP and does not target private, loopback, or link-local IPs.
func AssertSafeTargetURL(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, newErr("SSRF_BLOCKED", fmt.Sprintf("invalid URL: %v", err))
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, newErr("SSRF_BLOCKED", fmt.Sprintf("unsupported URL scheme %q", parsed.Scheme))
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return nil, newErr("SSRF_BLOCKED", "missing URL host")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return nil, newErr("SSRF_BLOCKED", fmt.Sprintf("blocked local/internal hostname %q", host))
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isUnsafeAddr(addr) {
			return nil, newErr("SSRF_BLOCKED", fmt.Sprintf("blocked non-public IP %s", addr))
		}
		return parsed, nil
	}
	ips, err := net.LookupIP(host)
	if err == nil {
		for _, ip := range ips {
			if addr, ok := netip.AddrFromSlice(ip); ok {
				if isUnsafeAddr(addr.Unmap()) {
					return nil, newErr("SSRF_BLOCKED", fmt.Sprintf("hostname %q resolved to blocked IP %s", host, addr))
				}
			}
		}
	}
	return parsed, nil
}

func isUnsafeAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
}

// ValidateAgentURI checks that a creduent:// or legacy agent:// URI has no path-traversal segments.
func ValidateAgentURI(uri string) (string, string, error) {
	trimmed := strings.TrimSpace(uri)
	var rest string
	switch {
	case strings.HasPrefix(trimmed, "creduent://"):
		rest = strings.TrimPrefix(trimmed, "creduent://")
	case strings.HasPrefix(trimmed, "agent://"):
		rest = strings.TrimPrefix(trimmed, "agent://")
	default:
		return "", "", newErr("PATH_TRAVERSAL", "agent URI must use creduent:// or agent:// scheme")
	}
	if strings.Contains(rest, "..") || strings.Contains(rest, "\\") || strings.ContainsAny(rest, "\x00\r\n") {
		return "", "", newErr("PATH_TRAVERSAL", "path traversal or control characters rejected in agent URI")
	}
	parts := strings.Split(strings.Split(rest, "#")[0], "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", newErr("INVALID_SCHEMA", "agent URI must have <namespace>/<agent>")
	}
	return parts[0], parts[1], nil
}

// VerifyDocument verifies a Creduent v1.1 or v2.0 agent manifest locally (fail-closed).
func VerifyDocument(doc map[string]any, expectedAgentID string) VerifyResult {
	if doc == nil {
		return VerifyResult{Valid: false, Reason: "document is nil"}
	}
	version, _ := doc["version"].(string)
	if version == "" {
		if cv, ok := doc["creduent_version"].(string); ok {
			version = cv
		}
	}
	if version == "" {
		return VerifyResult{Valid: false, Reason: "Invalid schema: missing version"}
	}

	var agentID, owner, pubKey string
	if version == "2.0" {
		identity, _ := doc["identity"].(map[string]any)
		policy, _ := doc["policy"].(map[string]any)
		if identity == nil || policy == nil {
			return VerifyResult{Valid: false, Version: version, Reason: "v2.0 document requires identity and policy"}
		}
		agentID, _ = identity["agent_id"].(string)
		owner, _ = identity["owner"].(string)
		if keys, ok := identity["keys"].([]any); ok {
			for _, rawK := range keys {
				kMap, _ := rawK.(map[string]any)
				if kMap == nil {
					continue
				}
				if revoked, _ := kMap["revoked"].(bool); revoked {
					continue
				}
				if expStr, _ := kMap["expires_at"].(string); expStr != "" {
					expTime, err := time.Parse(time.RFC3339, expStr)
					if err != nil || !expTime.After(time.Now().UTC()) {
						continue
					}
				}
				if pk, _ := kMap["public_key"].(string); pk != "" {
					pubKey = pk
					break
				}
			}
		}
	} else {
		agentID, _ = doc["agent_id"].(string)
		owner, _ = doc["owner"].(string)
		pubKey, _ = doc["public_key"].(string)
		if _, ok := doc["capabilities"]; !ok {
			return VerifyResult{Valid: false, Version: version, AgentID: agentID, Reason: "Invalid schema: missing capabilities"}
		}
	}

	if agentID == "" || pubKey == "" {
		return VerifyResult{Valid: false, Version: version, AgentID: agentID, Reason: "Invalid schema: missing agent_id or active public_key"}
	}
	if _, _, err := ValidateAgentURI(agentID); err != nil {
		return VerifyResult{Valid: false, Version: version, AgentID: agentID, Reason: err.Error()}
	}
	if expectedAgentID != "" && agentID != expectedAgentID {
		return VerifyResult{Valid: false, Version: version, AgentID: agentID, Reason: fmt.Sprintf("agent_id mismatch: got %q, expected %q", agentID, expectedAgentID)}
	}
	if !strings.HasPrefix(owner, "mailto:") && !strings.HasPrefix(owner, "https://") {
		return VerifyResult{Valid: false, Version: version, AgentID: agentID, Reason: "owner must use mailto: or https:// scheme"}
	}
	if tsh, ok := doc["tool_schema_hash"].(string); ok && tsh != "" && !sha256PrefixedRe.MatchString(tsh) {
		return VerifyResult{Valid: false, Version: version, AgentID: agentID, Reason: "invalid tool_schema_hash format"}
	}
	if nkh, ok := doc["next_key_hash"].(string); ok && nkh != "" && !sha256PrefixedRe.MatchString(nkh) {
		return VerifyResult{Valid: false, Version: version, AgentID: agentID, Reason: "invalid next_key_hash format"}
	}

	sig, _ := doc["signature"].(string)
	if sig == "" {
		return VerifyResult{Valid: false, Version: version, AgentID: agentID, Reason: "missing signature"}
	}
	ok, err := VerifySignature(doc, sig, pubKey)
	if err != nil || !ok {
		reason := "Ed25519 signature verification failed"
		if err != nil {
			reason = err.Error()
		}
		return VerifyResult{Valid: false, Version: version, AgentID: agentID, Reason: reason}
	}

	tsh, _ := doc["tool_schema_hash"].(string)
	return VerifyResult{
		Valid:          true,
		AgentID:        agentID,
		Version:        version,
		ToolSchemaHash: tsh,
		Document:       doc,
	}
}

