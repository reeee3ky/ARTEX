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

// syncTaskScopePolicy builds and attaches a hard RoE ScopePolicy on t.Guard from
// bound CompanyScope rules and global/task AssetInterceptRules.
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

	blockRules, _ := e.m.pg.ListAssetInterceptRules()
	var allowRules []db.AssetInterceptRule
	if numericTaskID > 0 && e.m.assets != nil {
		tb, ta, err := e.m.assets.TaskInterceptRulesSplit(numericTaskID)
		if err == nil {
			blockRules = append(blockRules, tb...)
			allowRules = ta
		}
	}
	if !hasCompanyScope && len(blockRules) == 0 && len(allowRules) == 0 {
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
		if hosts, err := e.m.assets.HostsByTask(numericTaskID); err == nil {
			for _, h := range hosts {
				clean := strings.ToLower(strings.TrimSpace(h))
				if ip := net.ParseIP(clean); ip != nil && ip.IsPrivate() {
					pivots[clean] = true
				}
			}
		}
	}
	if hasCompanyScope {
		t.Guard.SetScopePolicy(&guard.ScopePolicy{
			AllowedDomains:     domains,
			AllowedHosts:       hosts,
			AllowedCIDRs:       cidrs,
			VerifiedPivotHosts: pivots,
			AssetGateFn:        gateFn,
		})
	} else {
		t.Guard.SetScopePolicy(&guard.ScopePolicy{
			VerifiedPivotHosts:         pivots,
			AssetGateFn:                gateFn,
			AllowUnscopedWhenNoCompany: true,
		})
	}
}

func (s *Server) registerInternalHookRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/internal/hook/pre-tool-use", s.internalHookPreToolUse)
	mux.HandleFunc("POST /api/internal/hook/activity", s.internalHookActivity)
	mux.HandleFunc("POST /api/internal/hook/coord", s.internalHookCoord)
	mux.HandleFunc("POST /api/internal/hook/sso-session", s.internalHookSSOSession)
}

func (s *Server) internalHookSSOSession(w http.ResponseWriter, _ *http.Request) {
	if s.m != nil && s.m.pg != nil {
		if existing, _, err := s.m.pg.GetSetting(authPassKey); err == nil && existing == "" {
			raw := make([]byte, 16)
			_, _ = rand.Read(raw)
			if hash, herr := bcrypt.GenerateFromPassword([]byte(hex.EncodeToString(raw)), bcrypt.DefaultCost); herr == nil {
				_, _ = s.m.pg.InsertSettingIfAbsent(authPassKey, string(hash))
			}
		}
	}
	key := s.jwtKey
	if len(key) == 0 {
		writeErr(w, 503, "jwt key not ready")
		return
	}
	tok, err := signJWT(key)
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
