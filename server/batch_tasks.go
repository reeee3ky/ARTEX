package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const maxBatchTargets = 500

type createBatchTasksReq struct {
	createTaskReq
	Targets          []string `json:"targets"`
	ConcurrencyLimit *int     `json:"concurrency_limit,omitempty"` // >=1 automatically turns on FIFO task queueing at this cap
	AutoScope        *bool    `json:"auto_scope,omitempty"`        // default true: add per-target allow rule so tasks never bleed across targets
}

func parseBatchTargetLines(raw []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, block := range raw {
		for _, line := range strings.Split(block, "\n") {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			// Strip inline `# comment` preceded by whitespace (preserving URL fragments without space)
			if idx := strings.Index(s, " #"); idx > 0 {
				s = strings.TrimSpace(s[:idx])
			}
			key := strings.ToLower(s)
			if s == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, s)
		}
	}
	return out
}

func targetHostRule(target string) (kind, pattern, label string) {
	t := strings.TrimSpace(target)
	host := t
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			host = u.Hostname()
			label = u.Host
		}
	} else {
		if idx := strings.IndexByte(host, '/'); idx > 0 {
			host = host[:idx]
		}
		if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
			label = host
			host = h
		}
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if label == "" {
		label = host
	}
	if host == "" {
		return "", "", t
	}
	if _, _, err := net.ParseCIDR(host); err == nil {
		return "cidr", host, host
	}
	if net.ParseIP(host) != nil {
		return "exact_ip", host, label
	}
	if strings.Contains(host, ".") && !strings.ContainsAny(host, " \t*:/") {
		return "exact_domain", strings.TrimSuffix(host, "."), label
	}
	return "", "", label
}

func formatBatchTaskDescription(tmpl, target string) string {
	trimmed := strings.TrimSpace(tmpl)
	if trimmed == "" {
		return "授权安全评估目标站点：" + target
	}
	if strings.Contains(trimmed, "{target}") {
		return strings.ReplaceAll(trimmed, "{target}", target)
	}
	return "授权安全评估目标站点：" + target + "\n\n" + trimmed
}

func extractFirstTargetToken(text string) string {
	for _, re := range []*regexp.Regexp{goalURLRE, goalDomainRE, goalIPv4RE, goalLocalhostRE, goalPathRE} {
		if m := strings.TrimSpace(re.FindString(text)); m != "" {
			return m
		}
	}
	return ""
}

// normalizeOperatorGoal enriches concise operator goals (especially compact Chinese
// goals where the target URL/host was entered in Description or Batch Targets) so
// they carry both the explicit `[Target: ...]` anchor and verifiable acceptance
// criteria required by goalGateCheck (>= 80 UTF-8 bytes + target anchor).
func normalizeOperatorGoal(goal, description, explicitTarget string, hasLinkedScope bool) string {
	g := strings.TrimSpace(goal)
	if g == "" {
		g = "全面探测并验证授权目标范围内的中高危安全漏洞"
	}
	if explicitTarget != "" {
		if strings.Contains(g, "{target}") {
			g = strings.ReplaceAll(g, "{target}", explicitTarget)
		} else if extractFirstTargetToken(g) == "" {
			g += " [Target: " + explicitTarget + "]"
		}
	} else if extractFirstTargetToken(g) == "" {
		if fromDesc := extractFirstTargetToken(description); fromDesc != "" {
			g += " [Target: " + fromDesc + "]"
		} else if hasLinkedScope {
			g += " [targetless]"
		}
	}
	if !goalTargetlessRE.MatchString(g) && len(g) < goalMinLen {
		g += " —— 严格限定在当前任务授权目标范围内执行非破坏性安全验证，所有确认漏洞须附可复现请求响应或命令回执证据。"
	}
	return g
}

func (s *Server) createTasksBatch(w http.ResponseWriter, r *http.Request) {
	var req createBatchTasksReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	targets := parseBatchTargetLines(req.Targets)
	if len(targets) == 0 {
		writeErr(w, 400, "targets must contain at least one site URL, domain, or IP")
		return
	}
	if len(targets) > maxBatchTargets {
		writeErr(w, 400, fmt.Sprintf("at most %d targets may be created in one batch", maxBatchTargets))
		return
	}
	if len(req.LLMProfileIDs) == 0 && req.LLMProfileID != nil {
		req.LLMProfileIDs = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	timeoutAction, err := db.NormalizeTaskTimeoutAction(req.TimeoutAction)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(req.SourceTaskIDs) > db.MaxTaskSourceCount {
		writeErr(w, 400, fmt.Sprintf("at most %d source tasks may be selected", db.MaxTaskSourceCount))
		return
	}
	sourceIDs := make([]int64, 0, len(req.SourceTaskIDs))
	seenSources := map[int64]bool{}
	for _, raw := range req.SourceTaskIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			writeErr(w, 400, "invalid or duplicate source task id")
			return
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			writeErr(w, 400, fmt.Sprintf("source task #%d not found", id))
			return
		}
		seenSources[id] = true
		sourceIDs = append(sourceIDs, id)
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, 400, fmt.Sprintf("invalid linked companies: at most %d valid companies may be selected", db.MaxTaskCompanyCount))
		return
	}
	baseRules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		writeErr(w, 400, "invalid task-level intercept rules: "+err.Error())
		return
	}
	if err := s.checkSandboxReady(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}

	// Enable FIFO concurrency cap before creating the batch so tasks past the cap queue cleanly in order.
	if req.ConcurrencyLimit != nil && *req.ConcurrencyLimit >= 1 {
		if err := s.m.SetConcurrency(true, *req.ConcurrencyLimit); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}

	autoScope := req.AutoScope == nil || *req.AutoScope
	prefix := strings.TrimSpace(req.Name)
	created := make([]any, 0, len(targets))
	queuedCount := 0
	runningCount := 0

	for _, target := range targets {
		taskRules := append([]db.TaskInterceptRuleInput(nil), baseRules...)
		kind, pattern, label := targetHostRule(target)
		if autoScope && kind != "" && pattern != "" {
			if ruleIn, rerr := buildTaskInterceptRules([]taskInterceptRuleReq{{
				Enabled: true,
				Action:  "allow",
				Kind:    kind,
				Pattern: pattern,
				Note:    "batch auto-scope",
			}}); rerr == nil {
				taskRules = append(taskRules, ruleIn...)
			}
		}
		taskName := label
		if prefix != "" {
			taskName = prefix + " · " + label
		}
		desc := formatBatchTaskDescription(req.Description, target)
		goal := normalizeOperatorGoal(req.Goal, desc, target, len(companyIDs) > 0 || len(taskRules) > 0)
		if err := goalGateCheck(goal); err != nil {
			writeErr(w, 400, err.Error())
			return
		}

		t, err := s.m.CreateTaskWithOptions(desc, goal, db.TaskCreateOptions{
			Name:                taskName,
			CategoryID:          req.CategoryID,
			SourceTaskIDs:       sourceIDs,
			CompanyIDs:          companyIDs,
			LLMProfileIDs:        req.LLMProfileIDs,
			TimeoutSeconds:       req.TimeoutSeconds,
			TimeoutAction:        timeoutAction,
			PlanHeartbeatSeconds: req.PlanHeartbeatSeconds,
			PlanQuietMode:       req.PlanQuietMode,
			CoverageEnabled:     req.CoverageEnabled,
			TaskMode:            req.TaskMode,
			CoverageProfile:     req.CoverageProfile,
			CoverageRiskClasses: req.CoverageRiskClasses,
			InterceptRules:      taskRules,
			LLMRotate:           req.LLMRotate,
			TargetGate:          req.TargetGate,
		})
		if err != nil {
			if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
				writeErr(w, 400, "task category not found or invalid")
				return
			}
			if errors.Is(err, db.ErrTaskCompanyIDsInvalid) || errors.Is(err, db.ErrTaskCompanyNotFound) {
				writeErr(w, 400, "linked company not found or invalid")
				return
			}
			writeErr(w, 500, err.Error())
			return
		}
		if len(req.Credentials) > 0 {
			taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
			for _, c := range req.Credentials {
				if _, cerr := s.m.PG().UpsertTaskCredential(taskNum, db.TaskCredentialInput{
					Domain: c.Domain, Username: c.Username, Password: c.Password,
					Source: "user", Note: c.Note,
				}); cerr != nil {
					writeErr(w, 400, "invalid credential for "+c.Domain+": "+cerr.Error())
					return
				}
			}
		}
		s.launchTask(t, desc+" "+goal, req.SeedFirstIntent != nil && *req.SeedFirstIntent)
		st := s.resolvedTaskStatus(t)
		if st == "queued" || t.Queued {
			queuedCount++
		} else {
			runningCount++
		}
		created = append(created, taskDTO(t, st))
		log.Printf("[task-batch] created task #%s target=%q status=%s", t.ID, target, st)
	}
	writeJSON(w, 201, map[string]any{
		"tasks":         created,
		"total":         len(created),
		"running_count": runningCount,
		"queued_count":  queuedCount,
	})
}
