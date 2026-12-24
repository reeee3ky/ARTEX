package agent

import (
	"strings"
	"testing"
)

func TestIsNegativeConclusionAndDetectDeadlockPivot(t *testing.T) {
	if !IsNegativeConclusion("OA nginx .sql deny not bypassable, returns 403") {
		t.Fatal("expected exclusion conclusion to be classified negative")
	}
	if IsNegativeConclusion("Obtained admin session and RCE on /tools.php") {
		t.Fatal("positive RCE breakthrough must not be classified negative")
	}

	summaries := []string{
		"probe api.corp.example.com -> 429 WAF blocked",
		"retry api.corp.example.com -> connection reset / banned",
		"enum static.corp.example.com -> 200 ok",
	}
	target, hits := DetectDeadlockPivot(summaries, 2)
	if target != "api.corp.example.com" || hits != 2 {
		t.Fatalf("expected deadlock on api.corp.example.com (2), got %q (%d)", target, hits)
	}

	// Regression for Task #1: email domains ("mintukumar908580@gmail.com") and JS filenames
	// ("UsersPage.js") must NEVER be extracted as deadlock targets.
	emailAndChunkSummaries := []string{
		"test account mintukumar908580@gmail.com login -> UsersPage.js WAF 429 timed out",
		"retry mintukumar908580@gmail.com -> TicketsAdminPage.js WAF 429 timed out",
	}
	if badTarget, _ := DetectDeadlockPivot(emailAndChunkSummaries, 2); badTarget != "" {
		t.Fatalf("email domain / JS chunk must not be mistaken for target host, got %q", badTarget)
	}

	// Regression: normal completed ("done") intents with expected RBAC 403 must NOT trigger deadlock.
	doneRBACOverview := map[string]any{
		"recent_done_intents": []map[string]any{
			{"id": int64(1), "text": "Test /api/v1/admin/export on jeecash.ai", "state": "done", "summary": "user token got HTTP 403 FORBIDDEN"},
			{"id": int64(2), "text": "Test /api/v1/admin/users on jeecash.ai", "state": "done", "summary": "user token got HTTP 403 FORBIDDEN"},
		},
	}
	if got := renderDeadlockPivotFromOverview(doneRBACOverview); got != "" {
		t.Fatalf("normal done intents with RBAC 403 must not trigger deadlock pivot, got %q", got)
	}

	ov := map[string]any{
		"recent_done_intents": []map[string]any{
			{"id": int64(1), "text": "Test fileserver 172.19.0.3", "state": "blocked", "blocked_reason": "172.19.0.3 connection refused / banned"},
			{"id": int64(2), "text": "Retry 172.19.0.3 bypass", "state": "exhausted", "blocked_reason": "172.19.0.3 unreachable"},
		},
	}
	note := renderDeadlockPivotFromOverview(ov)
	if !strings.Contains(note, "172.19.0.3") || !strings.Contains(note, "list_untested_assets") {
		t.Fatalf("unexpected pivot note: %q", note)
	}
	if strings.Contains(note, "禁止继续针对") {
		t.Fatalf("deadlock note must remain advisory and never forbid authorized targets: %q", note)
	}

	// Single-host scope + coverage disabled: must constrain to allowedHosts and omit list_untested_assets.
	singleHostNote, tgt, _ := renderDeadlockPivotAdvisory(ov, map[string]bool{"jeecash.ai": true}, false)
	if singleHostNote != "" || tgt != "" {
		t.Fatalf("out-of-scope host 172.19.0.3 must be ignored when allowedHosts={jeecash.ai}, got %q", singleHostNote)
	}
	inScopeBlocked := map[string]any{
		"recent_done_intents": []map[string]any{
			{"id": int64(11), "text": "Fuzz api.jeecash.ai", "state": "blocked", "blocked_reason": "api.jeecash.ai Cloudflare 403 WAF rate limited"},
			{"id": int64(12), "text": "Retry api.jeecash.ai", "state": "exhausted", "blocked_reason": "api.jeecash.ai 429 rate limited"},
		},
	}
	singleHostNote, tgt, _ = renderDeadlockPivotAdvisory(inScopeBlocked, map[string]bool{"jeecash.ai": true}, false)
	if tgt != "api.jeecash.ai" || strings.Contains(singleHostNote, "list_untested_assets") || strings.Contains(singleHostNote, "禁止") {
		t.Fatalf("unexpected single-host coverage-off advisory: target=%q note=%q", tgt, singleHostNote)
	}
}
