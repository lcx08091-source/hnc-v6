//go:build !linux && !android

package main

import (
	"context"
	"os/exec"

	"hnc.io/dpid/safeexec"
)

func captureRadioChild(ctx context.Context, cmd *exec.Cmd, limit int) ([]byte, bool, error) {
	return safeexec.Capture(ctx, cmd, limit, false)
}
