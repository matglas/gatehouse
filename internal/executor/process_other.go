//go:build !unix

package executor

import (
	"os"
	"os/exec"
)

// configureProcess is a no-op on platforms without the Unix Setpgid attribute.
func configureProcess(cmd *exec.Cmd) {}

// killTree can only signal the direct child on these platforms.
func killTree(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// pidAlive falls back to asking the OS for a process handle.
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	_ = p.Release()
	return true
}
