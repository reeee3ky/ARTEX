package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestTaskTimerRuntimeSetCancelAndAutoPause(t *testing.T) {
	skipWithoutDSN(t)

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	// Create an unbounded task (timeout_seconds=0, like Task #1 in production).
	task, err := m.CreateTaskWithOptions("timer-test", "Audit https://timer.example.test", db.TaskCreateOptions{
		TimeoutSeconds: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}

	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		var r *bytes.Buffer
		if body != "" {
			r = bytes.NewBufferString(body)
		} else {
			r = bytes.NewBuffer(nil)
		}
		req := httptest.NewRequest(method, path, r)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Validation errors.
	for _, bad := range []string{`{}`, `{"seconds":-1}`, `{"seconds":60,"action":"invalid"}`} {
		rec := do("PUT", "/api/tasks/"+task.ID+"/timer", bad)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad body %s: got %d (%s), want 400", bad, rec.Code, rec.Body.String())
		}
	}

	// 2. Set a 120s timer on an unbounded task, then cancel it (seconds=0).
	recSet := do("PUT", "/api/tasks/"+task.ID+"/timer", `{"seconds":120,"action":"pause"}`)
	if recSet.Code != http.StatusOK {
		t.Fatalf("set timer 120s: %d %s", recSet.Code, recSet.Body.String())
	}
	var setResp struct {
		TimeoutSeconds   int    `json:"timeout_seconds"`
		TimeoutAction    string `json:"timeout_action"`
		DeadlineUnix     int64  `json:"deadline_unix"`
		RemainingSeconds int64  `json:"remaining_seconds"`
	}
	if err := json.Unmarshal(recSet.Body.Bytes(), &setResp); err != nil {
		t.Fatal(err)
	}
	if setResp.TimeoutSeconds != 120 || setResp.TimeoutAction != "pause" || setResp.DeadlineUnix <= 0 || setResp.RemainingSeconds <= 0 {
		t.Fatalf("unexpected set timer response: %+v", setResp)
	}

	recClear := do("PUT", "/api/tasks/"+task.ID+"/timer", `{"seconds":0,"action":"pause"}`)
	if recClear.Code != http.StatusOK {
		t.Fatalf("clear timer: %d %s", recClear.Code, recClear.Body.String())
	}

	// 3. Set a 1s auto-pause timer on the running task and verify it auto-pauses
	// cleanly, clears the expired one-shot countdown, and stays running after Resume.
	recShort := do("PUT", "/api/tasks/"+task.ID+"/timer", `{"seconds":1,"action":"pause"}`)
	if recShort.Code != http.StatusOK {
		t.Fatalf("set 1s auto-pause: %d %s", recShort.Code, recShort.Body.String())
	}

	deadlineWait := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadlineWait) {
		if task.lifecycleSnapshot().Paused {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	snap := task.lifecycleSnapshot()
	if !snap.Paused {
		t.Fatalf("expected task to auto-pause after 1s countdown, got lifecycle=%+v", snap)
	}
	if snap.TimeoutSeconds != 0 || snap.DeadlineAt != 0 {
		t.Fatalf("expected expired one-shot auto-pause countdown to be cleared, got lifecycle=%+v", snap)
	}

	// Resume must succeed and NOT immediately re-pause.
	recRes := do("POST", "/api/tasks/"+task.ID+"/control", `{"action":"resume"}`)
	if recRes.Code != http.StatusOK {
		t.Fatalf("resume after auto-pause: %d %s", recRes.Code, recRes.Body.String())
	}
	time.Sleep(400 * time.Millisecond)
	if task.lifecycleSnapshot().Paused {
		t.Fatalf("resumed task immediately re-paused!")
	}
}
