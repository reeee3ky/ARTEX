package agent

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var (
	reBlockerReason = regexp.MustCompile(`(?i)\b(403|429|waf|blocked|ban(?:ned)?|unreachable|no route|timed? out|refused|reset)\b|封禁|不可达|拦截|阻断|超时`)
	// Hard transport/WAF/rate-limit block cues for deadlock detection (excludes bare
	// application-level RBAC 403 on completed intents unless accompanied by WAF/ban/timeout).
	reHardDeadlockReason = regexp.MustCompile(`(?i)\b(429|waf|cloudflare\s+403|cf\s+403|rate[\s_-]*limit(?:ed)?|account\s+locked|ban(?:ned)?|unreachable|no\s+route|timed?\s+out|connection\s+refused|connection\s+reset|refused|reset)\b|封禁|不可达|限流|拦截|阻断|连接超时|连接拒绝`)
	reTargetToken        = regexp.MustCompile(`(?i)(\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)`)
	reNegativeText       = regexp.MustCompile(`(?i)\b(not viable|not reproducible|not bypassable|cannot|no differential|negative|excluded)\b|不可绕过|无法绕过|未复现|阴性|排除|无有效`)
	reExplicitURLInText  = regexp.MustCompile(`(?i)\bhttps?://([^\s/'"<>)\]]+)`)
)

// nonHostFileExts prevents filenames/chunks/configs (e.g. "UsersPage.js",
// "app.css", "application.yml", "config.php") from being mistaken for target domains.
var nonHostFileExts = map[string]bool{
	"js": true, "mjs": true, "cjs": true, "ts": true, "tsx": true, "jsx": true,
	"css": true, "scss": true, "map": true, "json": true, "jsonl": true,
	"html": true, "htm": true, "php": true, "jsp": true, "jspx": true,
	"asp": true, "aspx": true, "py": true, "pyc": true, "go": true,
	"java": true, "class": true, "jar": true, "war": true, "rb": true, "rs": true,
	"sql": true, "db": true, "sqlite": true, "zip": true, "tar": true, "gz": true, "tgz": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "ico": true, "webp": true,
	"woff": true, "woff2": true, "ttf": true, "eot": true, "pdf": true, "doc": true, "docx": true,
	"txt": true, "md": true, "yml": true, "yaml": true, "xml": true, "toml": true, "ini": true,
	"env": true, "log": true, "bak": true, "old": true, "tmp": true, "sh": true, "bat": true,
	"token": true, "lock": true, "sock": true,
}

func isPlausibleTargetHostToken(s string, matchStart, matchEnd int, allowedHosts map[string]bool) (string, bool) {
	if matchStart > 0 {
		prev := s[matchStart-1]
		// Reject email domains (e.g. "mintukumar908580@gmail.com" -> "@gmail.com")
		// and tokens embedded inside version strings ("v1.2.3.4") or identifiers.
		if prev == '@' || (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || (prev >= '0' && prev <= '9') || prev == '_' {
			return "", false
		}
	}
	if matchEnd < len(s) {
		next := s[matchEnd]
		if next == '@' || (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') || (next >= '0' && next <= '9') || next == '_' {
			return "", false
		}
	}
	tok := strings.ToLower(strings.TrimSpace(s[matchStart:matchEnd]))
	if tok == "" {
		return "", false
	}
	if ip := net.ParseIP(tok); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return "", false
		}
		if len(allowedHosts) > 0 && !hostMatchesAllowedSet(tok, allowedHosts) {
			return "", false
		}
		return tok, true
	}
	// Must contain at least one ASCII letter and a valid non-file TLD.
	lastDot := strings.LastIndexByte(tok, '.')
	if lastDot <= 0 || lastDot == len(tok)-1 {
		return "", false
	}
	tld := tok[lastDot+1:]
	if len(tld) < 2 || nonHostFileExts[tld] {
		return "", false
	}
	allDigitsTLD := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigitsTLD = false
			break
		}
	}
	if allDigitsTLD {
		return "", false
	}
	if len(allowedHosts) > 0 && !hostMatchesAllowedSet(tok, allowedHosts) {
		return "", false
	}
	return tok, true
}

func hostMatchesAllowedSet(host string, allowed map[string]bool) bool {
	if len(allowed) == 0 {
		return true
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if allowed[h] {
		return true
	}
	for a := range allowed {
		if a != "" && net.ParseIP(a) == nil && strings.HasSuffix(h, "."+a) {
			return true
		}
	}
	return false
}

// knownTaskHosts builds the set of known in-scope/discovered task hostnames & IPs
// from AssetStore plus explicit URLs in the task's goal/description so deadlock
// target extraction never blames unrelated email domains or third-party text tokens.
func knownTaskHosts(as *db.AssetStore, taskID int64, goal, desc string) map[string]bool {
	out := map[string]bool{}
	add := func(raw string) {
		raw = strings.ToLower(strings.TrimSpace(raw))
		if raw == "" {
			return
		}
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				raw = strings.ToLower(u.Hostname())
			}
		} else if h, _, err := net.SplitHostPort(raw); err == nil {
			raw = strings.ToLower(strings.Trim(h, "[]"))
		}
		raw = strings.Trim(strings.TrimSuffix(raw, "."), "[]")
		if raw != "" && raw != "localhost" && raw != "127.0.0.1" {
			out[raw] = true
		}
	}
	if as != nil && taskID > 0 {
		if hosts, err := as.HostsByTaskWithSources(taskID); err == nil {
			for _, h := range hosts {
				add(h)
			}
		}
	}
	for _, m := range reExplicitURLInText.FindAllStringSubmatch(goal+"\n"+desc, -1) {
		if len(m) == 2 {
			add("http://" + strings.TrimRight(m[1], ".,;:!?)"))
		}
	}
	return out
}

// IsNegativeConclusion reports whether a fact/summary only records an exclusion or block
// rather than forward capability progress, preventing negative spam from masking stalls.
func IsNegativeConclusion(text string) bool {
	s := strings.TrimSpace(text)
	if s == "" {
		return false
	}
	return reNegativeText.MatchString(s) || reBlockerReason.MatchString(s)
}

// DetectDeadlockPivot inspects recent blocked/failed intent summaries and returns
// the repeatedly blocked host/domain when >= threshold turns blame the same target.
func DetectDeadlockPivot(summaries []string, threshold int) (blockedTarget string, hits int) {
	return DetectDeadlockPivotForHosts(summaries, threshold, nil)
}

// DetectDeadlockPivotForHosts is DetectDeadlockPivot optionally constrained to
// valid task hosts/domains (when allowedHosts is non-empty).
func DetectDeadlockPivotForHosts(summaries []string, threshold int, allowedHosts map[string]bool) (blockedTarget string, hits int) {
	if threshold <= 0 {
		threshold = 2
	}
	if len(summaries) < threshold {
		return "", 0
	}
	window := summaries
	if len(window) > 6 {
		window = window[len(window)-6:]
	}
	counts := map[string]int{}
	for _, s := range window {
		if !reHardDeadlockReason.MatchString(s) && !reBlockerReason.MatchString(s) {
			continue
		}
		seen := map[string]bool{}
		for _, idx := range reTargetToken.FindAllStringIndex(s, -1) {
			tok, ok := isPlausibleTargetHostToken(s, idx[0], idx[1], allowedHosts)
			if !ok || seen[tok] {
				continue
			}
			seen[tok] = true
			counts[tok]++
		}
	}
	for tok, c := range counts {
		if c >= threshold && (c > hits || (c == hits && tok < blockedTarget)) {
			blockedTarget = tok
			hits = c
		}
	}
	return blockedTarget, hits
}

func collectBlockedIntentSummaries(ov map[string]any) (recent []string, latestID int64) {
	rows, _ := ov["recent_done_intents"].([]map[string]any)
	for _, it := range rows {
		state := fmt.Sprint(it["state"])
		// Only inspect genuinely blocked or exhausted intents — NOT ordinary "done"
		// intents whose summary happens to mention an expected RBAC 403 baseline.
		if state != "blocked" && state != "exhausted" {
			continue
		}
		blockedReason := strings.TrimSpace(fmt.Sprint(it["blocked_reason"]))
		if blockedReason == "<nil>" {
			blockedReason = ""
		}
		text := strings.TrimSpace(fmt.Sprint(it["text"]))
		if text == "<nil>" {
			text = ""
		}
		summary := strings.TrimSpace(fmt.Sprint(it["summary"]))
		if summary == "<nil>" {
			summary = ""
		}
		combined := strings.TrimSpace(strings.Join([]string{blockedReason, text, summary}, " "))
		if combined == "" || !reHardDeadlockReason.MatchString(combined) {
			continue
		}
		if id, ok := it["id"].(int64); ok && id > latestID {
			latestID = id
		}
		recent = append(recent, combined)
	}
	return recent, latestID
}

func renderDeadlockPivotFromOverview(ov map[string]any) string {
	note, _, _ := renderDeadlockPivotAdvisory(ov, nil, true)
	return note
}

func renderDeadlockPivotAdvisory(ov map[string]any, allowedHosts map[string]bool, coverageEnabled bool) (note string, target string, latestID int64) {
	recent, latestID := collectBlockedIntentSummaries(ov)
	target, hits := DetectDeadlockPivotForHosts(recent, 2, allowedHosts)
	if target == "" {
		return "", "", 0
	}
	multiHost := len(allowedHosts) == 0 || len(allowedHosts) > 1
	var guidance string
	if multiHost {
		guidance = fmt.Sprintf("建议避免在 `%s` 的同一受阻路径上重复同构探测，可优先切换攻击面/认证路径，或转向其他已授权范围内未受阻资产", target)
	} else {
		guidance = fmt.Sprintf("当前任务仅包含 `%s` 范围内目标，建议勿在同一受阻探测手法上机械重试，改为切换该目标上的低耦合接口、被动分析或不同权限路径", target)
	}
	if coverageEnabled {
		guidance += "（可参考 `list_untested_assets` 盘点尚未覆盖的授权端点）"
	}
	note = fmt.Sprintf(
		"\n\n【受阻转向建议（系统提示，不限制合法规划）】：最近有 %d 条受阻/耗尽意图在 `%s` 上遭遇限流/WAF/连接不可达。%s。",
		hits, target, guidance,
	)
	return note, target, latestID
}
