package guard

import (
	"context"
	"encoding/json"
	"net"
	"testing"
)

func TestRoEScopePolicyHardBlocksOutOfScopeAndAllowsAuthorized(t *testing.T) {
	_, cidr, _ := net.ParseCIDR("10.10.0.0/16")
	g := New()
	g.SetScopePolicy(&ScopePolicy{
		AllowedDomains:     []string{"example.com"},
		AllowedCIDRs:       []*net.IPNet{cidr},
		VerifiedPivotHosts: map[string]bool{"172.19.0.3": true},
		BlockedHosts:       map[string]string{"prod-pay.example.com": "payment forbidden"},
	})

	call := func(tool string, payload map[string]string) (bool, string) {
		in, _ := json.Marshal(payload)
		blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), tool, in)
		return blocked, msg
	}

	if b, _ := call("Bash", map[string]string{"command": "curl -s https://api.example.com/v1/ping"}); b {
		t.Fatal("authorized subdomain should be allowed")
	}
	if b, _ := call("Bash", map[string]string{"command": "curl -s http://10.10.5.9:8080/"}); b {
		t.Fatal("authorized CIDR host should be allowed")
	}
	if b, _ := call("Bash", map[string]string{"command": "ssh admin@172.19.0.3"}); b {
		t.Fatal("verified internal pivot host should be allowed")
	}
	if b, msg := call("Bash", map[string]string{"command": "curl -s https://evil-unauth.org/"}); !b || msg == "" {
		t.Fatalf("expected out-of-scope domain to be blocked, got blocked=%v msg=%q", b, msg)
	}
	if b, _ := call("Bash", map[string]string{"command": "curl -s https://prod-pay.example.com/"}); !b {
		t.Fatal("expected blocked subdomain to be rejected")
	}

	// Regression: non-network bookkeeping and local file tools must NEVER be blocked
	// when quoting third-party URLs, CDN/Cloudflare IPs, or version numbers.
	if b, msg := call("record_fact", map[string]string{"summary": "DNS resolved to Cloudflare 104.26.4.85 and ref https://github.com/org/repo"}); b {
		t.Fatalf("record_fact must never be blocked by RoE: %s", msg)
	}
	if b, msg := call("report_finding", map[string]string{"summary": "Leaked script from https://cdn.jsdelivr.net/npm/pkg", "evidence": "Server IP 104.26.4.85"}); b {
		t.Fatalf("report_finding must never be blocked by RoE: %s", msg)
	}
	if b, msg := call("Write", map[string]string{"file_path": "/tmp/poc.py", "content": "# ref https://owasp.org\nVERSION = '2.4.58.1'\n"}); b {
		t.Fatalf("local Write tool must never be blocked by RoE: %s", msg)
	}
	// Version numbers in Bash commands ("Apache/2.4.58.1", "v1.2.3.4") must not be parsed as IPv4 targets.
	if b, msg := call("Bash", map[string]string{"command": "python3 -c \"print('Apache/2.4.58.1 v1.2.3.4')\""}); b {
		t.Fatalf("version string in Bash command must not be mistaken for IPv4 target: %s", msg)
	}

	// ShadowOnly opt-in mode records audit warning without blocking execution.
	shadowGuard := New()
	shadowGuard.SetScopePolicy(&ScopePolicy{
		AllowedDomains: []string{"example.com"},
		ExemptHosts:    map[string]bool{"pypi.org": true},
		ShadowOnly:     true,
	})
	rawExempt, _ := json.Marshal(map[string]string{"command": "curl -s https://pypi.org/simple/"})
	if b, _, _ := shadowGuard.Hooks().PreToolUse(context.Background(), "Bash", rawExempt); b {
		t.Fatal("exempt host must pass without warning")
	}
	rawOut, _ := json.Marshal(map[string]string{"command": "curl -s https://unapproved-osint.example.net/"})
	if b, _, _ := shadowGuard.Hooks().PreToolUse(context.Background(), "Bash", rawOut); b {
		t.Fatal("ShadowOnly RoE policy must never block tool execution")
	}
	foundWarn := false
	for _, entry := range shadowGuard.Audit() {
		if entry.Action == "shadow_warn" {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatal("expected shadow_warn audit entry for out-of-scope target in ShadowOnly mode")
	}
}
