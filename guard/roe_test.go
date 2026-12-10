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
}
