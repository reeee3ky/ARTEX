package server

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// ReapOrphanIntentProcesses scans /proc on Linux after an intent finishes or is
// cancelled and terminates any detached background child process whose working
// directory or command line still lives inside the finished intent's runDir
// (<workDir>/tasks/<taskID>/i<intentID>).
func ReapOrphanIntentProcesses(workDir string, taskID, intentID int64) int {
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
		matched := false
		if cwd, lerr := os.Readlink(filepath.Join(procPath, "cwd")); lerr == nil {
			cleanCwd := filepath.Clean(cwd)
			if cleanCwd == intentDir || strings.HasPrefix(cleanCwd, prefix) {
				matched = true
			}
		}
		if !matched {
			if cmdRaw, rerr := os.ReadFile(filepath.Join(procPath, "cmdline")); rerr == nil {
				cmdStr := strings.ReplaceAll(string(cmdRaw), "\x00", " ")
				if strings.Contains(cmdStr, intentDir) {
					matched = true
				}
			}
		}
		if matched {
			if syscall.Kill(pid, syscall.SIGTERM) == nil {
				reaped++
			}
		}
	}
	return reaped
}
