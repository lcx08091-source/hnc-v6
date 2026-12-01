package safeexec

import (
	"os/exec"
	"time"
)

// Harden bounds pipe cleanup as well as cancellation. Call before Start on a
// command created with exec.CommandContext.
func Harden(cmd *exec.Cmd, waitDelay time.Duration) *exec.Cmd {
	isolateProcess(cmd)
	if cmd.Cancel != nil {
		cmd.Cancel = func() error { return KillGroup(cmd) }
	}
	cmd.WaitDelay = waitDelay
	return cmd
}
