//go:build unix

package control

import (
	"os/exec"
	"syscall"
)

// configureProcessGroup isolates a spawned child process into its own process
// group so cancellation/timeout terminates the entire process tree cleanly.
func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
