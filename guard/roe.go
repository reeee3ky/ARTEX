package guard

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// ScopePolicy enforces an unbypassable Rules-of-Engagement (RoE) target fence
// before user-editable intercept rules run. When nil, no RoE check is applied.
type ScopePolicy struct {
	AllowedDomains             []string
	AllowedHosts               []string
	AllowedCIDRs               []*net.IPNet
	VerifiedPivotHosts         map[string]bool
	BlockedHosts               map[string]string                // exact host/domain -> reason
	AssetGateFn                func(host string) (bool, string) // optional task/global AssetInterceptRule evaluator
	AllowUnscopedWhenNoCompany bool                             // true when only block/allow rules exist without company scope
}

var (
	reURLHost = regexp.MustCompile(`(?i)\b(?:https?|ftp|ssh|ws|wss)://([^\s/'"<>:;]+)`)
	reIPv4    = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
)

// SetScopePolicy installs or clears the hard RoE scope policy on this Guard.
func (g *Guard) SetScopePolicy(p *ScopePolicy) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.scope = p
}

func (g *Guard) scopePolicy() *ScopePolicy {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.scope
}

func extractTargetHosts(toolName string, raw json.RawMessage) []string {
	text := string(raw)
	switch toolName {
	case "WebFetch":
		var in struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(raw, &in) == nil && in.URL != "" {
			if u, err := url.Parse(in.URL); err == nil && u.Hostname() != "" {
				return []string{strings.ToLower(u.Hostname())}
			}
		}
	}
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
		if idx := strings.LastIndex(h, "@"); idx >= 0 {
			h = h[idx+1:]
		}
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, m := range reURLHost.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range reIPv4.FindAllStringSubmatch(text, -1) {
		if net.ParseIP(m[1]) != nil {
			add(m[1])
		}
	}
	return out
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// CheckTarget reports whether a single host/IP is permitted by p.
func (p *ScopePolicy) CheckTarget(host string) (bool, string) {
	if p == nil {
		return true, ""
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || isLoopbackHost(h) {
		return true, ""
	}
	if p.AssetGateFn != nil {
		if ok, reason := p.AssetGateFn(h); !ok {
			return false, reason
		}
	}
	if p.BlockedHosts != nil {
		if reason, blocked := p.BlockedHosts[h]; blocked {
			if reason == "" {
				reason = "命中资产黑名单: " + h
			}
			return false, reason
		}
	}
	if p.VerifiedPivotHosts != nil && p.VerifiedPivotHosts[h] {
		return true, ""
	}
	if p.AllowUnscopedWhenNoCompany {
		return true, ""
	}
	for _, exact := range p.AllowedHosts {
		if strings.EqualFold(strings.TrimSpace(exact), h) {
			return true, ""
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		for _, cidr := range p.AllowedCIDRs {
			if cidr != nil && cidr.Contains(ip) {
				return true, ""
			}
		}
		return false, "目标 IP 超出任务授权范围 (RoE): " + h
	}
	for _, dom := range p.AllowedDomains {
		d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(dom), "."))
		if d != "" && (h == d || strings.HasSuffix(h, "."+d)) {
			return true, ""
		}
	}
	return false, "目标域名超出任务授权范围 (RoE): " + h
}
