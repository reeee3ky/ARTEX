package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInternalHookEndpointsAuthSteerAndCoord(t *testing.T) {
	t.Setenv("ARTEX_HOOK_TOKEN", "secret-bridge-token-123")
	srv := &Server{
		engine: NewEngine(nil),
		jwtKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	srv.engine.steerMu.Lock()
	srv.engine.steerBox[77] = []string{"Pivot to /api/v2/export"}
	srv.engine.steerMu.Unlock()

	h := srv.Handler()

	// 1. Missing/wrong X-Artex-Hook-Token -> 401
	unauthReq := httptest.NewRequest("POST", "/api/internal/hook/pre-tool-use", bytes.NewReader([]byte(`{"tool":"Bash"}`)))
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without valid hook token, got %d", unauthRec.Code)
	}

	// 2. Valid token drains steerBox and evaluates PreToolUse
	body, _ := json.Marshal(map[string]any{
		"task_id":   "1",
		"intent_id": "77",
		"agent":     "keystone-pi",
		"tool":      "Bash",
		"input":     map[string]string{"command": "curl -s http://127.0.0.1/"},
	})
	req := httptest.NewRequest("POST", "/api/internal/hook/pre-tool-use", bytes.NewReader(body))
	req.Header.Set(hookTokenHeader, "secret-bridge-token-123")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var preOut struct {
		Action string   `json:"action"`
		Steers []string `json:"steers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &preOut); err != nil {
		t.Fatal(err)
	}
	if preOut.Action != "allow" || len(preOut.Steers) != 1 || preOut.Steers[0] != "Pivot to /api/v2/export" {
		t.Fatalf("unexpected pre-tool-use response: %+v", preOut)
	}

	// 3. Coord endpoint claims single-writer spray lock and blocks rival worker
	coordBody1, _ := json.Marshal(map[string]any{
		"op":          "claim_spray",
		"task_id":     "task-1",
		"target":      "https://oa.example.com/login",
		"owner":       "worker-a",
		"ttl_seconds": 60,
	})
	creq1 := httptest.NewRequest("POST", "/api/internal/hook/coord", bytes.NewReader(coordBody1))
	creq1.Header.Set(hookTokenHeader, "secret-bridge-token-123")
	crec1 := httptest.NewRecorder()
	h.ServeHTTP(crec1, creq1)
	var dec1 SprayDecision
	_ = json.Unmarshal(crec1.Body.Bytes(), &dec1)
	if !dec1.Allowed {
		t.Fatalf("expected first spray claim allowed, got %+v", dec1)
	}

	coordBody2, _ := json.Marshal(map[string]any{
		"op":          "claim_spray",
		"task_id":     "task-1",
		"target":      "https://oa.example.com/login",
		"owner":       "worker-b",
		"ttl_seconds": 60,
	})
	creq2 := httptest.NewRequest("POST", "/api/internal/hook/coord", bytes.NewReader(coordBody2))
	creq2.Header.Set(hookTokenHeader, "secret-bridge-token-123")
	crec2 := httptest.NewRecorder()
	h.ServeHTTP(crec2, creq2)
	var dec2 SprayDecision
	_ = json.Unmarshal(crec2.Body.Bytes(), &dec2)
	if dec2.Allowed || dec2.Reason != "spray_lock_held" {
		t.Fatalf("expected rival spray claim blocked with spray_lock_held, got %+v", dec2)
	}

	// 4. SSO session mints a valid ARTEX JWT that passes verifyJWT
	ssoReq := httptest.NewRequest("POST", "/api/internal/hook/sso-session", bytes.NewReader([]byte(`{}`)))
	ssoReq.Header.Set(hookTokenHeader, "secret-bridge-token-123")
	ssoRec := httptest.NewRecorder()
	h.ServeHTTP(ssoRec, ssoReq)
	if ssoRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on sso-session, got %d: %s", ssoRec.Code, ssoRec.Body.String())
	}
	var ssoOut struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
	}
	_ = json.Unmarshal(ssoRec.Body.Bytes(), &ssoOut)
	if !ssoOut.OK || !verifyJWT(ssoOut.Token, srv.jwtKey) {
		t.Fatalf("minted SSO token failed verifyJWT: %+v", ssoOut)
	}
}
