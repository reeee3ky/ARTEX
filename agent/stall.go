package agent

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	reBlockerReason = regexp.MustCompile(`(?i)\b(403|429|waf|blocked|ban(?:ned)?|unreachable|no route|timed? out|refused|reset)\b|封禁|不可达|拦截|阻断|超时`)
	reTargetToken   = regexp.MustCompile(`(?i)\b(\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b`)
	reNegativeText  = regexp.MustCompile(`(?i)\b(not viable|not reproducible|not bypassable|cannot|no differential|negative|excluded)\b|不可绕过|无法绕过|未复现|阴性|排除|无有效`)
)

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
		if !reBlockerReason.MatchString(s) {
			continue
		}
		seen := map[string]bool{}
		for _, m := range reTargetToken.FindAllStringSubmatch(s, -1) {
			tok := strings.ToLower(m[1])
			if seen[tok] {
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

func renderDeadlockPivotFromOverview(ov map[string]any) string {
	rows, _ := ov["recent_done_intents"].([]map[string]any)
	var recent []string
	for _, it := range rows {
		state := fmt.Sprint(it["state"])
		if state == "blocked" || state == "exhausted" || state == "done" {
			txt := strings.TrimSpace(fmt.Sprintf("%v %v %v", it["blocked_reason"], it["text"], it["summary"]))
			if txt != "" {
				recent = append(recent, txt)
			}
		}
	}
	target, hits := DetectDeadlockPivot(recent, 2)
	if target == "" {
		return ""
	}
	return fmt.Sprintf(
		"\n\n【防死锁强转向指令（系统自动检测）】：最近已有 %d 条意图连续在目标 `%s` 上遭遇封禁/WAF/不可达或仅产出排除性结论。"+
			"禁止继续针对 `%s` 派发同类探测或盲等解封；请立即调用 `list_untested_assets` 转向尚未覆盖的其他授权资产或低耦合攻击面。",
		hits, target, target,
	)
}
