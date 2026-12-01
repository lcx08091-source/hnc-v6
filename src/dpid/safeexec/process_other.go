//go:build !linux && !android

package safeexec

import (
	"os"
	"os/exec"
)

func isolateProcess(*exec.Cmd) {}

func KillGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return os.ErrProcessDone
	}
	return cmd.Process.Kill()
}
