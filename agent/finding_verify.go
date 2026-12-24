package agent

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

var (
	reSpeculativeClaim = regexp.MustCompile(`(?i)^(疑似|可能存在|推测|根据版本|仅凭版本|未实际触发|待验证|suspected|potential cve based on version)`)

	// Explicit non-finding / negative static-review declarations in finding title,
	// concluding summary verdict, or self-declared confidence_rationale.
	// Deliberately NEVER applied to evidence or counterevidence so legitimate
	// findings quoting negative controls, 403/404 baselines, or bounded impact pass.
	reNegativeFindingTitle = regexp.MustCompile(
		`(?i)(` +
			`未发现.{0,24}(?:漏洞|sink|注入|越权|绕过|风险|问题)|` +
			`不存在.{0,20}(?:漏洞|sink|注入|越权)|` +
			`无确认漏洞|未检出.{0,16}漏洞|` +
			`[（(][^）)]*未实测[^）)]*[）)]|` +
			`\bno\s+(?:[a-z0-9_-]+\s+){0,3}(?:sink|vuln(?:erability|erabilities)?|defect|issue|xss|sqli|ssrf|idor|rce)s?\s+found\b|` +
			`\bnot\s+vulnerable\b` +
			`)`,
	)
	reNegativeFindingRationale = regexp.MustCompile(
		`(?i)(` +
			`负向结论而非漏洞确认|` +
			`不作为已确认漏洞|` +
			`而非报为已确认|` +
			`按["“']?假设未证实|` +
			`无确认漏洞|` +
			`\bnot\s+a\s+confirmed\s+(?:vulnerability|finding)\b|` +
			`\bnegative\s+conclusion\s+rather\s+than\b` +
			`)`,
	)
	reNegativeFindingSummaryVerdict = regexp.MustCompile(
		`(?i)(` +
			`故不确认漏洞|故不作为漏洞|不构成(?:已确认)?漏洞|` +
			`本轮无实现证据[，,；;。].*需.*实测|` +
			`结论[:：]\s*(?:无漏洞|未发现漏洞|阴性)|` +
			`\bconclusion:\s*no\s+vulnerability\b|` +
			`\bnot\s+a\s+vulnerability\b` +
			`)`,
	)
)

// ComputeClaimHash computes a canonical SHA-256 digest over a finding's core claim
// fields (name, vulnclass, summary, evidence) so edits to the claim can invalidate
// stale verification/report states.
func ComputeClaimHash(name, vulnClass, summary, evidence string) string {
	return db.ComputeFindingClaimHash(name, vulnClass, summary, evidence)
}

// extractDistinctiveAnchors pulls candidate verbatim substrings (>=6 runes,
// capped safely at 80 runes) from reported evidence to verify against recorded
// tool outputs without slicing UTF-8 byte lengths as rune indices.
func extractDistinctiveAnchors(evidence string) []string {
	var out []string
	for _, line := range strings.Split(evidence, "\n") {
		s := strings.TrimSpace(line)
		r := []rune(s)
		if len(r) < 6 {
			continue
		}
		if len(r) > 80 {
			s = string(r[:80])
		}
		out = append(out, s)
		if len(out) >= 12 {
			break
		}
	}
	return out
}

// VerifyFindingClaimedDefect rejects explicit negative/exclusion conclusions or
// untested static-review non-findings mistakenly submitted to report_finding
// instead of record_fact / record_coverage. It inspects only name, summary, and
// confidence_rationale — never evidence or counterevidence — so legitimate low
// or non-HTTP findings whose evidence/counterevidence mentions negative baselines
// are never rejected.
func VerifyFindingClaimedDefect(name, summary, confidenceRationale string) (bool, string) {
	nm := strings.TrimSpace(name)
	sum := strings.TrimSpace(summary)
	rat := strings.TrimSpace(confidenceRationale)
	if (nm != "" && reNegativeFindingTitle.MatchString(nm)) ||
		(rat != "" && reNegativeFindingRationale.MatchString(rat)) ||
		(sum != "" && reNegativeFindingSummaryVerdict.MatchString(sum)) {
		return false, "拒绝入库：report_finding 仅用于登记已证实存在的真实缺陷；当前提交标题或结论明确声明为排除性/未发现/未实测结论，请改用 record_fact（或覆盖度模式下的 record_coverage）记录已测否定面。"
	}
	return true, ""
}

// VerifyFindingGrounded enforces machine-level anti-hallucination checks before
// a finding is persisted into the database and triggers Reporter.
// To preserve 100% native ARTEX compatibility for legacy/planner/handoff callers
// (where report_finding schema requires only vulnclass+severity+summary and no
// worker tool_result trace exists), empty evidence without traffic_refs is only
// rejected when an active intent has recorded tool_result outputs (or in direct
// unit-test validation with ts == nil && intentID > 0).
func VerifyFindingGrounded(ts *db.ExplorationStore, intentID int64, summary, evidence string, refs []db.TrafficRef) (bool, string) {
	ev := strings.TrimSpace(evidence)
	sum := strings.TrimSpace(summary)
	if ok, reason := VerifyFindingClaimedDefect("", sum, ""); !ok {
		return false, reason
	}
	if len(refs) == 0 && (reSpeculativeClaim.MatchString(sum) || reSpeculativeClaim.MatchString(ev)) {
		return false, "拒绝入库：检测到未实际触发的推测性描述；未经实证的怀疑点请使用 record_fact(confidence='inferred')，不得直接登记为确认漏洞。"
	}
	if len(refs) == 0 && ts == nil && intentID > 0 && ev == "" {
		return false, "拒绝入库：确认漏洞必须提供真实触发的 evidence（命令/响应输出）或有效的 traffic_refs；若仅为推测线索，请改用 record_fact(confidence='inferred') 记录。"
	}
	// If traffic_refs are supplied, evidence.Store validates snapshot hashes atomically.
	// When no traffic_refs are supplied and the intent has recorded tool_result outputs,
	// require non-empty evidence with at least one verbatim anchor substring or token
	// overlap with real outputs.
	if len(refs) == 0 && ts != nil && intentID > 0 {
		acts, _, err := ts.ActivityList(&intentID, 0, 500)
		if err == nil && len(acts) > 0 {
			var corpus strings.Builder
			toolResults := 0
			for i := range acts {
				if acts[i].Kind != "tool_result" {
					continue
				}
				toolResults++
				detail, _ := ts.ActivityDetail(acts[i].ID)
				if detail == "" {
					detail = acts[i].Summary
				}
				corpus.WriteString(detail)
				corpus.WriteByte('\n')
			}
			if toolResults > 0 {
				if ev == "" {
					return false, "拒绝入库：当前意图已产生真实工具执行记录，确认漏洞必须提供真实触发的 evidence（命令/响应输出）或有效的 traffic_refs；若仅为推测线索，请改用 record_fact(confidence='inferred') 记录。"
				}
				haystack := strings.ToLower(corpus.String())
				anchors := extractDistinctiveAnchors(ev)
				matched := false
				for _, a := range anchors {
					if strings.Contains(haystack, strings.ToLower(a)) {
						matched = true
						break
					}
				}
				if !matched {
					// Fallback token overlap check (>=2 distinctive tokens >=5 chars)
					hits := 0
					seen := map[string]bool{}
					for _, tok := range strings.FieldsFunc(strings.ToLower(ev), func(r rune) bool {
						return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '/' || r == '.' || r == ':' || r >= 0x4e00 && r <= 0x9fff)
					}) {
						if utf8.RuneCountInString(tok) < 5 || seen[tok] {
							continue
						}
						seen[tok] = true
						if strings.Contains(haystack, tok) {
							hits++
							if hits >= 2 {
								matched = true
								break
							}
						}
					}
				}
				if !matched {
					return false, "拒绝入库：evidence 内容未在本意图的真实工具执行记录（tool_result）中找到匹配依据，疑似未实际执行或引用失真；请附上真实命令/报文原文片段，或改记 record_fact。"
				}
			}
		}
	}
	return true, ""
}
