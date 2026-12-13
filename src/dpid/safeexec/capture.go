package safeexec

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"
)

// Capture drains both noisy and quiet commands with a bounded retained prefix.
// The caller has already isolated the process group with Harden. Use a private
// pipe so we can detect a descendant holding it open even if its parent
// returned a nonzero exit code (exec.Cmd.Wait hides ErrWaitDelay in that case).
// With combined=false, stderr goes to the caller's chosen file or /dev/null.
func Capture(ctx context.Context, cmd *exec.Cmd, limit int, combined bool) (out []byte, overflow bool, err error) {
	if limit < 1 || cmd == nil || cmd.Stdout != nil || combined && cmd.Stderr != nil || cmd.WaitDelay <= 0 {
		return nil, false, errors.New("invalid bounded command")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, false, err
	}
	defer r.Close()
	cmd.Stdout = w
	if combined {
		cmd.Stderr = w
	}
	err = cmd.Start()
	_ = w.Close()
	if err != nil {
		return nil, false, err
	}
	buf := prefixBuffer{limit: limit}
	done := make(chan error, 1)
	go func() { _, readErr := io.Copy(&buf, r); done <- readErr }()
	waitErr := cmd.Wait()
	// Wait has now reaped the direct child. A helper may have exited with
	// descendants still producing output or silently keeping the pipe open.
	select {
	case readErr := <-done:
		return buf.Bytes(), buf.overflow, errors.Join(waitErr, readErr)
	default:
	}
	timer := time.NewTimer(cmd.WaitDelay)
	defer timer.Stop()
	select {
	case readErr := <-done:
		return buf.Bytes(), buf.overflow, errors.Join(waitErr, readErr)
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
		err = exec.ErrWaitDelay
	}
	_ = KillGroup(cmd)
	// Give terminated descendants a chance to close their own descriptors.
	// Only force-close our side if a process outside the group kept the pipe.
	forceClose := time.NewTimer(200 * time.Millisecond)
	defer forceClose.Stop()
	select {
	case <-done:
	case <-forceClose.C:
		_ = r.Close()
		<-done
	}
	return buf.Bytes(), buf.overflow, errors.Join(waitErr, err)
}

type prefixBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *prefixBuffer) Bytes() []byte { return b.buf.Bytes() }

func (b *prefixBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := b.limit - b.buf.Len(); n > remaining {
		b.overflow = true
		p = p[:remaining]
	}
	_, _ = b.buf.Write(p)
	return n, nil
}
