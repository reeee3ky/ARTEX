package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

var (
	reSpeculativeClaim = regexp.MustCompile(`(?i)^(疑似|可能存在|推测|根据版本|仅凭版本|未实际触发|待验证|suspected|potential cve based on version)`)
	reWhitespace       = regexp.MustCompile(`\s+`)
)

// ComputeClaimHash computes a canonical SHA-256 digest over a finding's core claim
// fields (name, vulnclass, summary, evidence) so edits to the claim can invalidate
// stale verification/report states.
func ComputeClaimHash(name, vulnClass, summary, evidence string) string {
	norm := func(s string) string {
		return reWhitespace.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), " ")
	}
	canonical := norm(name) + "\n" + norm(vulnClass) + "\n" + norm(summary) + "\n" + norm(evidence)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// extractDistinctiveAnchors pulls candidate verbatim substrings (>=6 runes) from
// the reported evidence to verify against recorded tool outputs.
func extractDistinctiveAnchors(evidence string) []string {
	var out []string
	for _, line := range strings.Split(evidence, "\n") {
		s := strings.TrimSpace(line)
		if utf8.RuneCountInString(s) < 6 {
			continue
		}
		if len(s) > 80 {
			r := []rune(s)
			s = string(r[:80])
		}
		out = append(out, s)
		if len(out) >= 12 {
			break
		}
	}
	return out
}

// VerifyFindingGrounded enforces machine-level anti-hallucination checks before
// a finding is persisted into the database and triggers Reporter.
func VerifyFindingGrounded(ts *db.ExplorationStore, intentID int64, summary, evidence string, refs []db.TrafficRef) (bool, string) {
	ev := strings.TrimSpace(evidence)
	sum := strings.TrimSpace(summary)
	if len(refs) == 0 && ev == "" {
		return false, "拒绝入库：确认漏洞必须提供真实触发的 evidence（命令/响应输出）或有效的 traffic_refs；若仅为推测线索，请改用 record_fact(confidence='inferred') 记录。"
	}
	if len(refs) == 0 && (reSpeculativeClaim.MatchString(sum) || reSpeculativeClaim.MatchString(ev)) {
		return false, "拒绝入库：检测到未实际触发的推测性描述；未经实证的怀疑点请使用 record_fact(confidence='inferred')，不得直接登记为确认漏洞。"
	}
	// If traffic_refs are supplied, evidence.Store validates snapshot hashes atomically.
	// When no traffic_refs are supplied and the intent has recorded tool_result outputs,
	// require at least one verbatim anchor substring or token overlap with real outputs.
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
