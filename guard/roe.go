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
	ExemptHosts                map[string]bool                  // platform/operator target-gate exempt hosts
	BlockedHosts               map[string]string                // exact host/domain -> reason
	AssetGateFn                func(host string) (bool, string) // optional task/global AssetInterceptRule evaluator
	AllowUnscopedWhenNoCompany bool
	ShadowOnly                 bool // when true, record audit warning without blocking execution
}

var (
	reURLHost = regexp.MustCompile(`(?i)\b(?:https?|ftp|ssh|ws|wss)://([^\s/'"<>:;]+)`)
	reIPv4    = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})`)
)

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

// extractTargetHosts inspects ONLY tools that actually initiate network or shell
// execution. Graph bookkeeping tools (record_fact, report_finding, insert_assets,
// add_hint, record_coverage) and local workspace file tools (Read, Write, Edit,
// MultiEdit, Grep, Glob, LS) never dial network targets directly, so URLs/IPs/versions
// quoted inside facts, findings, or scripts must never be blocked by RoE.
func extractTargetHosts(toolName string, raw json.RawMessage) []string {
	var text string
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
		return nil
	case "check_channel_reachability":
		var in struct {
			Address string `json:"address"`
		}
		if json.Unmarshal(raw, &in) == nil && strings.TrimSpace(in.Address) != "" {
			addr := strings.TrimSpace(in.Address)
			if h, _, err := net.SplitHostPort(addr); err == nil {
				h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
				if h != "" {
					return []string{h}
				}
			}
		}
		return nil
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(raw, &in) != nil {
			return nil
		}
		text = in.Command
	case "shell_send":
		var in struct {
			Text  string `json:"text"`
			Paste string `json:"paste"`
		}
		if json.Unmarshal(raw, &in) != nil {
			return nil
		}
		text = in.Text + "\n" + in.Paste
	default:
		return nil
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
	for _, idx := range reIPv4.FindAllStringIndex(text, -1) {
		// Ignore 4-octet version/OID tokens embedded in identifiers, package names,
		// or banner/version prefixes such as "v1.2.3.4", "Apache/2.4.58.1", "pkg-1.2.3.4",
		// or "1.2.3.4.5" (URLs with "://" are already extracted by reURLHost above).
		if idx[0] > 0 {
			prev := text[idx[0]-1]
			isURLSchemeSep := prev == '/' && idx[0] >= 3 && text[idx[0]-3:idx[0]] == "://"
			if !isURLSchemeSep && (prev == '/' || prev == '-' || prev == '.' || (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || (prev >= '0' && prev <= '9') || prev == '_') {
				continue
			}
		}
		if idx[1] < len(text) {
			next := text[idx[1]]
			if next == '.' || (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') || (next >= '0' && next <= '9') || next == '_' {
				continue
			}
		}
		cand := text[idx[0]:idx[1]]
		if net.ParseIP(cand) != nil {
			add(cand)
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
				reason = "Target matched asset blocklist: " + h
			}
			return false, reason
		}
	}
	if p.VerifiedPivotHosts != nil && p.VerifiedPivotHosts[h] {
		return true, ""
	}
	if p.ExemptHosts != nil && p.ExemptHosts[h] {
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
		return false, "Target IP outside authorized task RoE scope: " + h
	}
	for _, dom := range p.AllowedDomains {
		d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(dom), "."))
		if d != "" && (h == d || strings.HasSuffix(h, "."+d)) {
			return true, ""
		}
	}
	return false, "Target domain outside authorized task RoE scope: " + h
}
