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
	ID    int64
	Kind  string
	Title string
	Body  string
}

// RecallHit is a scored memory match surfaced back into a Worker's launch context.
type RecallHit struct {
	RecallDoc
	Score float64
}

var reRecallToken = regexp.MustCompile(`[\p{L}\p{N}_]+`)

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
					out = append(out, bg, bg)
				}
			}
		} else if len(tok) >= 2 {
			out = append(out, tok)
		}
	}
	return out
}

func tokenOverlap(qSet map[string]bool, text string) (float64, int) {
	if len(qSet) == 0 {
		return 0, 0
	}
	hToks := tokenizeRecall(text)
	if len(hToks) == 0 {
		return 0, 0
	}
	seen := map[string]bool{}
	inter := 0
	for _, t := range hToks {
		if qSet[t] && !seen[t] {
			seen[t] = true
			inter++
		}
	}
	return float64(inter) / float64(len(qSet)), inter
}

// RecallColdMemory ranks historical (especially ColdGraph-hidden) facts/assets
// against the current intent query using 2x title + 1x body CJK-aware overlap.
func RecallColdMemory(query string, docs []RecallDoc, limit int) []RecallHit {
	if limit <= 0 {
		limit = 5
	}
	qToks := tokenizeRecall(query)
	if len(qToks) == 0 || len(docs) == 0 {
		return nil
	}
	qSet := make(map[string]bool, len(qToks))
	for _, t := range qToks {
		qSet[t] = true
	}
	var hits []RecallHit
	for _, d := range docs {
		tScore, tHits := tokenOverlap(qSet, d.Title)
		bScore, bHits := tokenOverlap(qSet, d.Body)
		score := 2.0*tScore + bScore
		if (tHits+bHits >= 2 && score >= 0.10) || score >= 0.25 {
			hits = append(hits, RecallHit{RecallDoc: d, Score: score})
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].ID > hits[j].ID
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits
}

// renderColdRecallForIntent retrieves top-K relevant facts that were folded into
// ColdGraph digests so a Worker never loses critical earlier details (credentials,
// employee names, internal ports, config snippets).
func renderColdRecallForIntent(ts *db.ExplorationStore, intent *db.Node) string {
	if ts == nil || intent == nil {
		return ""
	}
	covered, err := ts.CoveredMembers()
	if err != nil || len(covered) == 0 {
		return ""
	}
	facts, err := ts.ListByKind(db.KindFact, 1000)
	if err != nil || len(facts) == 0 {
		return ""
	}
	var docs []RecallDoc
	for _, f := range facts {
		if _, isCovered := covered[f.ID]; !isCovered {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(f.Payload, &p)
		summary := fmt.Sprint(p["summary"])
		detail := fmt.Sprint(p["detail"])
		evidence := fmt.Sprint(p["evidence"])
		docs = append(docs, RecallDoc{
			ID:    f.ID,
			Kind:  "fact",
			Title: summary,
			Body:  detail + " " + evidence,
		})
	}
	hits := RecallColdMemory(string(intent.Payload), docs, 5)
	if len(hits) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【跨冷图精准记忆召回（系统从已折叠历史节点中按本意图相关性自动捞回，可直接参考或调 node_detail(id) 查看全文）】：\n")
	for _, h := range hits {
		snippet := h.Body
		r := []rune(snippet)
		if len(r) > 220 {
			snippet = string(r[:220]) + "…"
		}
		b.WriteString(fmt.Sprintf("- [fact #%d] %s — %s\n", h.ID, h.Title, strings.TrimSpace(snippet)))
	}
	return b.String()
}
