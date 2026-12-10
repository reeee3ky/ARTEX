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

	ov := map[string]any{
		"recent_done_intents": []map[string]any{
			{"id": 1, "text": "Test fileserver 172.19.0.3", "state": "blocked", "blocked_reason": "172.19.0.3 connection refused / banned"},
			{"id": 2, "text": "Retry 172.19.0.3 bypass", "state": "exhausted", "blocked_reason": "172.19.0.3 unreachable"},
		},
	}
	note := renderDeadlockPivotFromOverview(ov)
	if !strings.Contains(note, "172.19.0.3") || !strings.Contains(note, "list_untested_assets") {
		t.Fatalf("unexpected pivot note: %q", note)
	}
}
