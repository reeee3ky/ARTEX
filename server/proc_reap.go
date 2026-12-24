package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/agent"
)

var reSSHTunnelFlag = regexp.MustCompile(`(?:^|\s)-(?:[A-Za-z]*[LDRNWf][A-Za-z]*)\b`)

// shouldPreserveIntentProcess reports whether a process running inside an intent's
// working directory is an interactive PTY/tmux multiplexer, a browser sidecar, an
// active port-forwarding tunnel, or a relay endpoint registered in TargetCoordinator.
// Such long-lived support processes must not be killed when an intent finishes.
func shouldPreserveIntentProcess(comm, cmdline string, keepEndpoints []string) bool {
	c := strings.ToLower(strings.TrimSpace(comm))
	cmdLower := strings.ToLower(cmdline)
	switch c {
	case "tmux", "tmux: server", "screen", "chromium", "chrome", "headless_shell", "chisel", "frpc", "ligolo", "gost":
		return true
	}
	if strings.Contains(cmdLower, "artex-shell-") ||
		strings.Contains(cmdLower, "playwright") ||
		strings.Contains(cmdLower, "headless_shell") {
		return true
	}
	if (c == "ssh" || strings.HasPrefix(cmdLower, "ssh ") || strings.Contains(cmdLower, "/ssh ")) &&
		reSSHTunnelFlag.MatchString(cmdline) {
		return true
	}
	for _, ep := range keepEndpoints {
		ep = strings.ToLower(strings.TrimSpace(ep))
		if ep == "" {
			continue
		}
		if strings.Contains(cmdLower, ep) {
			return true
		}
		// Also match bare port when local is 127.0.0.1:<port> or localhost:<port>
		if idx := strings.LastIndexByte(ep, ':'); idx > 0 && idx+1 < len(ep) {
			hostPart := ep[:idx]
			portPart := ep[idx+1:]
			if (hostPart == "127.0.0.1" || hostPart == "localhost" || hostPart == "0.0.0.0") && len(portPart) >= 2 {
				if strings.Contains(cmdLower, ":"+portPart) || strings.Contains(cmdLower, " "+portPart+" ") {
					return true
				}
			}
		}
	}
	return false
}

// ReapOrphanIntentProcesses scans /proc on Linux after an intent finishes or is
// cancelled and terminates detached background child processes whose working
// directory or command line still lives inside the finished intent's runDir
// (<workDir>/tasks/<taskID>/i<intentID>), while preserving registered relays,
// tunnels, interactive tmux/PTY sessions, and browser sidecars.
func ReapOrphanIntentProcesses(workDir string, taskID, intentID int64) int {
	return ReapOrphanIntentProcessesWithKeep(workDir, taskID, intentID, agent.ActiveRelayEndpointsForTask(taskID))
}

// ReapOrphanIntentProcessesWithKeep is ReapOrphanIntentProcesses with an explicit
// list of active relay endpoints to preserve.
func ReapOrphanIntentProcessesWithKeep(workDir string, taskID, intentID int64, keepEndpoints []string) int {
	if workDir == "" || taskID <= 0 || intentID <= 0 {
		return 0
	}
	intentDir := filepath.Clean(filepath.Join(workDir, "tasks", strconv.FormatInt(taskID, 10), "i"+strconv.FormatInt(intentID, 10)))
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	selfPID := os.Getpid()
	reaped := 0
	prefix := intentDir + string(filepath.Separator)
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		procPath := filepath.Join("/proc", ent.Name())
		var cmdStr string
		if cmdRaw, rerr := os.ReadFile(filepath.Join(procPath, "cmdline")); rerr == nil {
			cmdStr = strings.TrimSpace(strings.ReplaceAll(string(cmdRaw), "\x00", " "))
		}
		matched := false
		if cwd, lerr := os.Readlink(filepath.Join(procPath, "cwd")); lerr == nil {
			cleanCwd := filepath.Clean(cwd)
			if cleanCwd == intentDir || strings.HasPrefix(cleanCwd, prefix) {
				matched = true
			}
		}
		if !matched && cmdStr != "" && strings.Contains(cmdStr, intentDir) {
			matched = true
		}
		if !matched {
			continue
		}
		commRaw, _ := os.ReadFile(filepath.Join(procPath, "comm"))
		if shouldPreserveIntentProcess(string(commRaw), cmdStr, keepEndpoints) {
			continue
		}
		if syscall.Kill(pid, syscall.SIGTERM) == nil {
			reaped++
		}
	}
	return reaped
}
