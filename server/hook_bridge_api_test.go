package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInternalHookEndpointsAuthSteerCoordAndSSO(t *testing.T) {
	t.Setenv("ARTEX_HOOK_TOKEN", "secret-bridge-token-123")
	srv := &Server{
		engine: NewEngine(nil),
		jwtKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	srv.engine.steerMu.Lock()
	srv.engine.steerBox[77] = []string{"Pivot to /api/v2/export"}
	srv.engine.steerMu.Unlock()

	h := srv.Handler()

	unauthReq := httptest.NewRequest("POST", "/api/internal/hook/pre-tool-use", bytes.NewReader([]byte(`{"tool":"Bash"}`)))
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without valid hook token, got %d", unauthRec.Code)
	}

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
	if _, ok := parseSessionJWT(ssoOut.Token, srv.jwtKey); !ssoOut.OK || !ok {
		t.Fatalf("minted SSO token failed parseSessionJWT: %+v", ssoOut)
	}
}
