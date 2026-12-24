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

func TestShouldPreserveIntentProcessProtectsTunnelsInteractiveShellsAndSidecars(t *testing.T) {
	keep := []string{"127.0.0.1:19001", "10.0.0.5:22"}
	cases := []struct {
		comm     string
		cmdline  string
		preserve bool
	}{
		{"tmux: server", "tmux -S /tmp/artex-shell-1.sock new-session -d -s s1", true},
		{"bash", "bash -c /tmp/artex-shell-1.sock", true},
		{"ssh", "ssh -fNL 127.0.0.1:9001:172.19.0.3:22 jump@1.2.3.4", true},
		{"socat", "socat TCP-LISTEN:19001,fork TCP:10.0.0.5:22", true},
		{"headless_shell", "/root/.cache/ms-playwright/chromium/headless_shell --remote-debugging-port=0", true},
		{"chisel", "chisel client 10.0.0.1:8080 R:socks", true},
		{"python3", "python3 /tmp/work/tasks/1/i5/fuzz_loop.py", false},
		{"sleep", "sleep 300", false},
	}
	for _, tc := range cases {
		got := shouldPreserveIntentProcess(tc.comm, tc.cmdline, keep)
		if got != tc.preserve {
			t.Errorf("shouldPreserveIntentProcess(%q, %q) = %v, want %v", tc.comm, tc.cmdline, got, tc.preserve)
		}
	}
}
