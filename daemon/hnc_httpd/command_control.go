package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"hnc.io/dpid/safeexec"
)

// Ordinary helper commands belong to this httpd. During shutdown refuse new
// work and wait for the original children to be reaped. Explicitly managed
// teardown commands (e.g. DNS removal) have their own context and deadline.
type commandSet struct {
	running sync.WaitGroup // ARM32: keep the atomic state first, including in old toolchains.
	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
}

func newCommandSet() *commandSet {
	ctx, cancel := context.WithCancel(context.Background())
	return &commandSet{ctx: ctx, cancel: cancel}
}

var httpCommands = newCommandSet()

func (g *commandSet) acquire() (context.Context, func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil {
		return g.ctx, func() {}
	}
	g.running.Add(1)
	return g.ctx, g.running.Done
}

func (g *commandSet) stop() {
	g.mu.Lock()
	g.cancel()
	g.mu.Unlock()
}
func (g *commandSet) wait() {
	g.running.Wait()
}

const commandTextLimit = 1024

func captureHelper(ctx context.Context, cmd *exec.Cmd, timeoutSec, limit int) (int, string) {
	out, overflow, err := safeexec.Capture(ctx, cmd, limit+1, true)
	rc := 0
	if err != nil {
		var ee *exec.ExitError
		switch {
		case ctx.Err() == context.DeadlineExceeded:
			return 124, fmt.Sprintf("timeout after %ds", timeoutSec)
		case ctx.Err() == context.Canceled:
			return 125, "command canceled"
		case errors.Is(err, exec.ErrWaitDelay):
			return 124, "timeout waiting for command output"
		case errors.As(err, &ee):
			rc = ee.ExitCode()
		default:
			return -1, err.Error()
		}
	}
	truncated := overflow || len(out) > limit
	if truncated {
		if limit > commandTextLimit && rc == 0 {
			return 75, "command output exceeds size limit"
		}
		end := limit
		for end > 0 && !utf8.RuneStart(out[end]) {
			end--
		}
		if end == 0 {
			end = limit
		}
		out = out[:end]
	}
	text := strings.ToValidUTF8(string(out), "\uFFFD")
	if truncated {
		text += "..."
	}
	return rc, text
}

func execHelper(parent context.Context, dir, name string, args []string, shell bool, timeoutSec, limit int) (int, string) {
	if name == "" || name == "." || name == ".." || name != filepath.Base(name) {
		return -1, "invalid helper name"
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(timeoutSec)*time.Second)
	defer cancel()
	bin := filepath.Join(dir, "bin", name)
	if shell {
		args = append([]string{bin}, args...)
		bin = "sh"
	}
	cmd := hardenCmd(exec.CommandContext(ctx, bin, args...))
	cmd.Env = hubAppendAndroidEnv("HNC_DIR="+dir, "HNC="+dir, "PATH="+hncExecPATH)
	return captureHelper(ctx, cmd, timeoutSec, limit)
}
