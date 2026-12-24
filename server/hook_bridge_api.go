package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/server/perm"
	"golang.org/x/crypto/bcrypt"
)

const hookTokenHeader = "X-Artex-Hook-Token"

func validHookToken(r *http.Request) bool {
	expected := strings.TrimSpace(os.Getenv("ARTEX_HOOK_TOKEN"))
	if expected == "" {
		return false
	}
	given := strings.TrimSpace(r.Header.Get(hookTokenHeader))
	if len(given) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(given), []byte(expected)) == 1
}

// TaskScopeRoEModeEnv controls optional RoE behavior for tasks without a
// company_scope ("off"/"" default = preserve native ARTEX TargetGate/unscoped
// workflows; "shadow" = audit-only warning without blocking; "enforce" = hard
// enforce against operator-approved task_scope egress grants).
const TaskScopeRoEModeEnv = "ARTEX_TASK_SCOPE_ROE"

func (e *Engine) syncTaskScopePolicy(t *Task, numericTaskID int64) {
	if t == nil || t.Guard == nil || e == nil || e.m == nil || e.m.pg == nil {
		return
	}
	var domains, hosts []string
	var cidrs []*net.IPNet
	hasCompanyScope := false
	cs := e.m.pg.Companies()
	for _, cid := range t.CompanyIDs {
		rules, err := cs.GetScope(cid)
		if err != nil {
			continue
		}
		for _, r := range rules {
			switch r.Kind {
			case "domain":
				if strings.TrimSpace(r.Domain) != "" {
					domains = append(domains, r.Domain)
					hasCompanyScope = true
				}
			case "ip", "cidr":
				if _, ipnet, err := net.ParseCIDR(strings.TrimSpace(r.Net)); err == nil {
					cidrs = append(cidrs, ipnet)
					hasCompanyScope = true
				} else if strings.TrimSpace(r.Raw) != "" {
					hosts = append(hosts, strings.TrimSpace(r.Raw))
					hasCompanyScope = true
				}
			}
		}
	}

	// Merge operator-approved task_scope egress grants so:
	//  (1) on company-scoped tasks, operator-approved task_scope expansions (e.g.
	//      an approved associated IP/subdomain) are honored rather than blocked;
	//  (2) when ARTEX_TASK_SCOPE_ROE=shadow|enforce is explicitly opted in,
	//      company-less tasks can audit or enforce operator-approved task_scope.
	hasApprovedTaskScope := false
	if numericTaskID > 0 {
		if grants, err := e.m.pg.TaskEgressGrants(numericTaskID); err == nil {
			for _, g := range grants {
				switch g.Kind {
				case "domain":
					if d := strings.TrimSpace(g.Value); d != "" {
						domains = append(domains, d)
						hasApprovedTaskScope = true
					}
				case "cidr":
					raw := strings.TrimSpace(g.Value)
					if _, ipnet, err := net.ParseCIDR(raw); err == nil {
						cidrs = append(cidrs, ipnet)
						hasApprovedTaskScope = true
					} else if ip := net.ParseIP(raw); ip != nil {
						hosts = append(hosts, ip.String())
						hasApprovedTaskScope = true
					}
				}
			}
		}
	}

	taskScopeMode := strings.ToLower(strings.TrimSpace(os.Getenv(TaskScopeRoEModeEnv)))
	optInTaskScope := hasApprovedTaskScope && (taskScopeMode == "shadow" || taskScopeMode == "enforce")

	blockRules, _ := e.m.pg.ListAssetInterceptRules()
	var allowRules []db.AssetInterceptRule
	if numericTaskID > 0 && e.m.assets != nil {
		if tb, ta, err := e.m.assets.TaskInterceptRulesSplit(numericTaskID); err == nil {
			blockRules = append(blockRules, tb...)
			allowRules = ta
		}
	}
	if !hasCompanyScope && !optInTaskScope && len(blockRules) == 0 && len(allowRules) == 0 {
		t.Guard.SetScopePolicy(nil)
		return
	}
	gateFn := func(host string) (bool, string) {
		var ds, ips []string
		if net.ParseIP(host) != nil {
			ips = []string{host}
		} else {
			ds = []string{host}
		}
		dec := db.EvaluateAssetGate(blockRules, allowRules, ds, ips, []string{"http://" + host, "https://" + host})
		return dec.Allowed, dec.Reason
	}
	pivots := map[string]bool{}
	if numericTaskID > 0 && e.m.assets != nil {
		if taskHosts, err := e.m.assets.HostsByTask(numericTaskID); err == nil {
			for _, h := range taskHosts {
				clean := strings.ToLower(strings.TrimSpace(h))
				if ip := net.ParseIP(clean); ip != nil && ip.IsPrivate() {
					pivots[clean] = true
				}
			}
		}
	}
	exempt := map[string]bool{}
	if exList, _, err := e.m.pg.TargetExemptions(); err == nil {
		for _, ex := range exList {
			if h := strings.ToLower(strings.TrimSpace(ex.Host)); h != "" {
				exempt[h] = true
			}
		}
	}
	if e.m.interceptor != nil {
		for _, ex := range e.m.interceptor.DerivedExemptions() {
			if h := strings.ToLower(strings.TrimSpace(ex.Host)); h != "" {
				exempt[h] = true
			}
		}
	}
	if hasCompanyScope || optInTaskScope {
		t.Guard.SetScopePolicy(&guard.ScopePolicy{
			AllowedDomains:     domains,
			AllowedHosts:       hosts,
			AllowedCIDRs:       cidrs,
			VerifiedPivotHosts: pivots,
			ExemptHosts:        exempt,
			AssetGateFn:        gateFn,
			ShadowOnly:         !hasCompanyScope && taskScopeMode == "shadow",
		})
	} else {
		t.Guard.SetScopePolicy(&guard.ScopePolicy{
			VerifiedPivotHosts:         pivots,
			ExemptHosts:                exempt,
			AssetGateFn:                gateFn,
			AllowUnscopedWhenNoCompany: true,
		})
	}
}

func (s *Server) registerInternalHookRoutes(mux *apiMux) {
	s.handle(mux, "POST /api/internal/hook/pre-tool-use", perm.Public, s.internalHookPreToolUse)
	s.handle(mux, "POST /api/internal/hook/activity", perm.Public, s.internalHookActivity)
	s.handle(mux, "POST /api/internal/hook/coord", perm.Public, s.internalHookCoord)
	s.handle(mux, "POST /api/internal/hook/sso-session", perm.Public, s.internalHookSSOSession)
}

func (s *Server) internalHookSSOSession(w http.ResponseWriter, r *http.Request) {
	if !validHookToken(r) {
		writeErr(w, 401, "Unauthorized internal hook call")
		return
	}
	if s.m != nil && s.m.pg != nil {
		if existing, _, err := s.m.pg.GetSetting(s.passwordHashKey()); err == nil && existing == "" {
			raw := make([]byte, 16)
			_, _ = rand.Read(raw)
			if hash, herr := bcrypt.GenerateFromPassword([]byte(hex.EncodeToString(raw)), bcrypt.DefaultCost); herr == nil {
				if ver, inserted, ierr := s.m.pg.InsertPassword(s.passwordHashKey(), string(hash), s.passwordVersionKey(), artexUsername); ierr == nil && inserted {
					s.applyPasswordVersion(ver)
				}
			}
		}
	}
	if len(s.jwtKey) == 0 {
		writeErr(w, 503, "jwt key not ready")
		return
	}
	if s.sessionStore() != nil {
		tok, err := s.issueSession(r, s.pwdVersion.Load())
		if err != nil {
			issueSessionFailed(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
		return
	}
	jti, err := newSessionID()
	if err != nil {
		writeErr(w, 500, "mint session id failed")
		return
	}
	tok, err := signSessionJWT(s.jwtKey, s.pwdVersion.Load(), jti, time.Now().Add(jwtTTL).Truncate(time.Second))
	if err != nil {
		writeErr(w, 500, "mint sso token failed")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
}

func (s *Server) drainAllSteers(intentID int64) []string {
	if s.engine == nil || intentID <= 0 {
		return nil
	}
	var out []string
	for {
		msg, ok := s.engine.drainSteer(intentID)
		if !ok {
			break
		}
		if strings.TrimSpace(msg) != "" {
			out = append(out, msg)
		}
	}
	return out
}

func (s *Server) internalHookPreToolUse(w http.ResponseWriter, r *http.Request) {
	if !validHookToken(r) {
		writeErr(w, 401, "Unauthorized internal hook call")
		return
	}
	var req struct {
		TaskID   string          `json:"task_id"`
		IntentID string          `json:"intent_id"`
		Agent    string          `json:"agent"`
		Tool     string          `json:"tool"`
		Input    json.RawMessage `json:"input"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid hook payload")
		return
	}
	iid, _ := strconv.ParseInt(strings.TrimSpace(req.IntentID), 10, 64)
	steers := s.drainAllSteers(iid)

	var task *Task
	if s.m != nil && req.TaskID != "" {
		task = s.m.ResolveTask(req.TaskID)
	}
	g := guard.New()
	if task != nil && task.Guard != nil {
		numID, _ := strconv.ParseInt(task.ID, 10, 64)
		if s.engine != nil {
			s.engine.syncTaskScopePolicy(task, numID)
		}
		g = task.Guard
	} else if s.m != nil && s.m.interceptor != nil {
		g = guard.NewWithInterceptor(s.m.interceptor)
	}
	ctx := r.Context()
	if task != nil {
		emit := func(a db.Activity) {
			if iid > 0 {
				nid := iid
				a.NodeID = &nid
			}
			a.Worker = req.Agent
			if s.engine != nil {
				s.engine.emitActivity(task, a)
			}
		}
		ctx = intercept.WithTaskContext(ctx, task.ID, req.Agent, emit)
	}
	blocked, msg, _ := g.Hooks().PreToolUse(ctx, req.Tool, req.Input)
	action := "allow"
	if blocked {
		action = "deny"
	}
	writeJSON(w, 200, map[string]any{
		"action":  action,
		"message": msg,
		"steers":  steers,
	})
}

func (s *Server) internalHookActivity(w http.ResponseWriter, r *http.Request) {
	if !validHookToken(r) {
		writeErr(w, 401, "Unauthorized internal hook call")
		return
	}
	var req struct {
		TaskID    string `json:"task_id"`
		IntentID  string `json:"intent_id"`
		Worker    string `json:"worker"`
		Kind      string `json:"kind"`
		Tool      string `json:"tool"`
		ToolUseID string `json:"tool_use_id"`
		IsError   bool   `json:"is_error"`
		Summary   string `json:"summary"`
		Detail    string `json:"detail"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid activity payload")
		return
	}
	if s.m != nil && s.engine != nil && req.TaskID != "" {
		if task := s.m.ResolveTask(req.TaskID); task != nil {
			act := db.Activity{
				Worker:    req.Worker,
				Kind:      req.Kind,
				Tool:      req.Tool,
				ToolUseID: req.ToolUseID,
				IsError:   req.IsError,
				Summary:   req.Summary,
				Detail:    req.Detail,
				CreatedAt: time.Now(),
			}
			if iid, err := strconv.ParseInt(strings.TrimSpace(req.IntentID), 10, 64); err == nil && iid > 0 {
				act.NodeID = &iid
			}
			s.engine.emitActivity(task, act)
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) internalHookCoord(w http.ResponseWriter, r *http.Request) {
	if !validHookToken(r) {
		writeErr(w, 401, "Unauthorized internal hook call")
		return
	}
	var req struct {
		Op         string `json:"op"`
		TaskID     string `json:"task_id"`
		Local      string `json:"local"`
		Target     string `json:"target"`
		Owner      string `json:"owner"`
		Detail     string `json:"detail"`
		TTLSeconds int    `json:"ttl_seconds"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid coord payload")
		return
	}
	coord := NewTargetCoordinator()
	if s.engine != nil && s.engine.coord != nil {
		coord = s.engine.coord
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	switch req.Op {
	case "register_relay":
		act, entry := coord.RegisterRelay(req.TaskID, req.Local, req.Target, req.Owner)
		writeJSON(w, 200, map[string]any{"action": act, "entry": entry})
	case "claim_spray":
		dec := coord.ClaimSpray(req.TaskID, req.Target, req.Owner, ttl)
		writeJSON(w, 200, dec)
	case "mark_compromised":
		coord.MarkCompromised(req.TaskID, req.Target, req.Owner, req.Detail)
		writeJSON(w, 200, map[string]any{"ok": true})
	case "mark_rate_limited":
		coord.MarkRateLimited(req.TaskID, req.Target, req.Owner, req.Detail, ttl)
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		writeErr(w, 400, "unsupported coord op")
	}
}
