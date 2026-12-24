package agent

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// RecallDoc represents one historical graph node (e.g. a ColdGraph-folded fact or asset).
type RecallDoc struct {
	ID       int64
	Kind     string
	Title    string
	Body     string
	Negative bool
}

// RecallHit is a scored memory match surfaced back into a Worker's launch context.
type RecallHit struct {
	RecallDoc
	Score float64
}

var reRecallToken = regexp.MustCompile(`[\p{L}\p{N}_]+`)

// recallBoilerplateTokens filters ubiquitous HTTP/JSON/pentest boilerplate words
// so generic target/protocol vocabulary ("api", "bearer", "token", "403", "测试",
// "接口") does not cause unrelated negative walls to match every Worker launch.
var recallBoilerplateTokens = map[string]bool{
	"http": true, "https": true, "api": true, "v1": true, "v2": true, "v3": true,
	"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true,
	"json": true, "html": true, "bearer": true, "token": true, "cookie": true,
	"header": true, "headers": true, "status": true, "code": true, "body": true,
	"error": true, "data": true, "true": true, "false": true, "null": true,
	"intent": true, "fact": true, "asset": true, "chunk": true, "chunks": true,
	"200": true, "301": true, "302": true, "400": true, "401": true, "403": true, "404": true, "500": true,
	"www": true, "com": true, "net": true, "org": true, "ai": true, "cn": true, "io": true,
	"测试": true, "接口": true, "请求": true, "响应": true, "返回": true, "目标": true,
	"站点": true, "页面": true, "参数": true, "字段": true, "验证": true, "确认": true,
	"审阅": true, "只读": true, "发现": true, "结果": true, "通过": true, "进行": true,
}

func tokenizeRecall(text string) []string {
	var out []string
	for _, tok := range reRecallToken.FindAllString(strings.ToLower(text), -1) {
		var cjk []rune
		for _, r := range tok {
			if r >= 0x4e00 && r <= 0x9fff {
				cjk = append(cjk, r)
			}
		}
		if len(cjk) > 0 {
			for i, r := range cjk {
				out = append(out, string(r))
				if i+1 < len(cjk) {
					// Emit CJK 2-grams ("密码", "员工", "账号") with extra weight over accidental single-char overlap.
					bg := string(cjk[i : i+2])
					if !recallBoilerplateTokens[bg] {
						out = append(out, bg, bg)
					}
				}
			}
		} else if len(tok) >= 2 && !recallBoilerplateTokens[tok] {
			out = append(out, tok)
		}
	}
	return out
}

func uniqueRecallSet(tokens []string) map[string]bool {
	s := make(map[string]bool, len(tokens))
	for _, t := range tokens {
		s[t] = true
	}
	return s
}

func weightedTokenOverlap(qWeights map[string]float64, qTotalWeight float64, specificTokens map[string]bool, text string) (score float64, specificHits int) {
	if len(qWeights) == 0 || qTotalWeight <= 0 {
		return 0, 0
	}
	hToks := tokenizeRecall(text)
	if len(hToks) == 0 {
		return 0, 0
	}
	seen := map[string]bool{}
	var sum float64
	for _, t := range hToks {
		w, ok := qWeights[t]
		if !ok || seen[t] {
			continue
		}
		seen[t] = true
		sum += w
		if specificTokens[t] {
			specificHits++
		}
	}
	return sum / qTotalWeight, specificHits
}

func isDocNegative(d RecallDoc) bool {
	if d.Negative {
		return true
	}
	title := strings.TrimSpace(d.Title)
	if strings.HasPrefix(title, "阴性") || strings.HasPrefix(strings.ToLower(title), "negative:") {
		return true
	}
	return IsNegativeConclusion(title)
}

// RecallColdMemory ranks historical (especially ColdGraph-hidden) facts/assets
// against the current intent query using 2x title + 1x body CJK-aware overlap,
// corpus document-frequency damping (so single-target domain tokens appearing in
// nearly every cold fact cannot trigger noisy hits), and positive-first ranking
// that preserves specific already-tested warnings without crowding out positive clues.
func RecallColdMemory(query string, docs []RecallDoc, limit int) []RecallHit {
	if limit <= 0 {
		limit = 5
	}
	qToks := tokenizeRecall(query)
	if len(qToks) == 0 || len(docs) == 0 {
		return nil
	}
	qSet := uniqueRecallSet(qToks)

	// Compute corpus document frequency across candidate docs when corpus has >=4 docs
	// so ubiquitous target hostname tokens (e.g. "jeecash" in >60% of facts) are damped.
	docFreq := make(map[string]int, len(qSet))
	if len(docs) >= 4 {
		for _, d := range docs {
			dSet := uniqueRecallSet(tokenizeRecall(d.Title + " " + d.Body))
			for t := range qSet {
				if dSet[t] {
					docFreq[t]++
				}
			}
		}
	}

	qWeights := make(map[string]float64, len(qSet))
	specificTokens := make(map[string]bool, len(qSet))
	var qTotalWeight float64
	for t := range qSet {
		w := 1.0
		isSingleCJK := len([]rune(t)) == 1
		if isSingleCJK {
			w = 0.35
		}
		if len(docs) >= 4 && float64(docFreq[t])/float64(len(docs)) > 0.60 {
			w *= 0.15
		} else if !isSingleCJK && !recallBoilerplateTokens[t] {
			specificTokens[t] = true
		}
		qWeights[t] = w
		qTotalWeight += w
	}
	// If query had only single-char CJK tokens (very short query), allow them as specific.
	if len(specificTokens) == 0 {
		for t := range qSet {
			specificTokens[t] = true
		}
	}

	var posHits, negHits []RecallHit
	for _, d := range docs {
		neg := isDocNegative(d)
		d.Negative = neg
		tScore, tSpec := weightedTokenOverlap(qWeights, qTotalWeight, specificTokens, d.Title)
		bScore, bSpec := weightedTokenOverlap(qWeights, qTotalWeight, specificTokens, d.Body)
		specHits := tSpec + bSpec
		score := 2.0*tScore + bScore
		if neg {
			// Negative/exclusion facts require specific mechanism/endpoint overlap (>=2)
			// and receive a modest penalty so positive facts take precedence.
			if specHits < 2 || score < 0.18 {
				continue
			}
			score *= 0.60
			negHits = append(negHits, RecallHit{RecallDoc: d, Score: score})
			continue
		}
		if (specHits >= 2 && score >= 0.10) || (specHits >= 1 && score >= 0.25) {
			posHits = append(posHits, RecallHit{RecallDoc: d, Score: score})
		}
	}
	sortHits := func(s []RecallHit) {
		sort.Slice(s, func(i, j int) bool {
			if s[i].Score != s[j].Score {
				return s[i].Score > s[j].Score
			}
			return s[i].ID > s[j].ID
		})
	}
	sortHits(posHits)
	sortHits(negHits)

	// Cap negative/exclusion recalls to at most max(1, limit/3) slots so positive
	// cold memories are never drowned out while preserving the top specific warning.
	maxNeg := limit / 3
	if maxNeg < 1 {
		maxNeg = 1
	}
	if len(negHits) > maxNeg {
		negHits = negHits[:maxNeg]
	}

	hits := append(posHits, negHits...)
	sortHits(hits)
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits
}

func extractIntentQueryText(rawPayload []byte) string {
	var p map[string]any
	if json.Unmarshal(rawPayload, &p) != nil || len(p) == 0 {
		return string(rawPayload)
	}
	var parts []string
	for _, k := range []string{"text", "summary", "detail", "target"} {
		if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
			parts = append(parts, strings.TrimSpace(v))
		}
	}
	if len(parts) == 0 {
		return string(rawPayload)
	}
	return strings.Join(parts, " ")
}

// renderColdRecallForIntent retrieves top-K relevant facts that were folded into
// ColdGraph digests (and are still cold, not revived into the hot projection) so
// a Worker never loses critical earlier details (credentials, employee names,
// internal ports, config snippets) while avoiding generic negative noise.
func renderColdRecallForIntent(ts *db.ExplorationStore, intent *db.Node) string {
	if ts == nil || intent == nil {
		return ""
	}
	covered, err := ts.CoveredMembers()
	if err != nil || len(covered) == 0 {
		return ""
	}
	var hotAtRender map[int64]bool
	if cg, _, cgErr := loadColdGraph(ts); cgErr == nil {
		hotAtRender = cg.hotSet()
	}
	facts, err := ts.ListByKind(db.KindFact, 1000)
	if err != nil || len(facts) == 0 {
		return ""
	}
	var docs []RecallDoc
	for _, f := range facts {
		if _, isCovered := covered[f.ID]; !isCovered || hotAtRender[f.ID] {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(f.Payload, &p)
		summary, _ := p["summary"].(string)
		detail, _ := p["detail"].(string)
		evidence, _ := p["evidence"].(string)
		outcome, _ := p["outcome"].(string)
		neg := strings.EqualFold(strings.TrimSpace(outcome), "negative") ||
			strings.EqualFold(strings.TrimSpace(outcome), "no_issue_found") ||
			IsNegativeConclusion(summary)
		docs = append(docs, RecallDoc{
			ID:       f.ID,
			Kind:     "fact",
			Title:    summary,
			Body:     strings.TrimSpace(detail + " " + evidence),
			Negative: neg,
		})
	}
	query := extractIntentQueryText(intent.Payload)
	hits := RecallColdMemory(query, docs, 5)
	if len(hits) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【跨冷图精准记忆召回（系统从已折叠历史节点中按本意图相关性自动捞回，可直接参考或调 node_detail(id) 查看全文）】：\n")
	for _, h := range hits {
		tag := "历史线索"
		if h.Negative {
			tag = "已测排除项"
		}
		snippet := h.Body
		r := []rune(snippet)
		if len(r) > 200 {
			snippet = string(r[:200]) + "…"
		}
		b.WriteString(fmt.Sprintf("- [fact #%d | %s] %s — %s\n", h.ID, tag, h.Title, strings.TrimSpace(snippet)))
	}
	return b.String()
}
