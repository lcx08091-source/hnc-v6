//go:build linux || android

package main

import (
	"context"
	"os/exec"
	"runtime"
	"syscall"

	"hnc.io/dpid/safeexec"
)

// Call after hardenCmd. Killing an owner releases its instance lock; a radio
// worker or bridge must not keep running independently of that owner.
// Linux delivers Pdeathsig on death of the *creating thread*. Keep that
// thread alive until Wait returns, including during cancellation.
func captureRadioChild(ctx context.Context, cmd *exec.Cmd, limit int) ([]byte, bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	return safeexec.Capture(ctx, cmd, limit, false)
}
