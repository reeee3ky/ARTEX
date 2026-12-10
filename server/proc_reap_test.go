package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestReapOrphanIntentProcesses(t *testing.T) {
	workDir := t.TempDir()
	runDir := filepath.Join(workDir, "tasks", "9", "i42")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sleep", "30")
	cmd.Dir = runDir
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	reaped := ReapOrphanIntentProcesses(workDir, 9, 42)
	if reaped < 1 {
		_ = cmd.Process.Kill()
		t.Fatalf("expected >=1 orphan process reaped, got %d", reaped)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("reaped process did not exit within 3s")
	}
}
