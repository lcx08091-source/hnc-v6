//go:build linux || android

package safeexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCapture620(t *testing.T) {
	for _, tc := range []struct {
		body     string
		cap      int
		all      bool
		expect   string
		overflow bool
		rc       int
	}{
		{"printf abc; printf def >&2", 6, true, "abcdef", false, 0},
		{"printf abc; printf def >&2; exit 8", 3, false, "abc", false, 8},
		{"printf abc; printf def >&2; exit 7", 4, true, "abcd", true, 7},
		{"head -c 8388608 /dev/zero; printf done > produced", 1024, true, strings.Repeat("\x00", 1024), true, 0},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := Harden(exec.CommandContext(ctx, "sh", "-c", tc.body), 250*time.Millisecond)
		cmd.Dir = t.TempDir()
		out, trunc, err := Capture(ctx, cmd, tc.cap, tc.all)
		cancel()
		if string(out) != tc.expect || trunc != tc.overflow || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.rc || (err == nil) != (tc.rc == 0) {
			t.Fatalf("got len=%d trunc=%v rc=%v err=%v", len(out), trunc, cmd.ProcessState, err)
		}
		if tc.cap == 1024 {
			if b, err := os.ReadFile(cmd.Dir + "/produced"); err != nil || string(b) != "done" {
				t.Fatal("writer not drained")
			}
		}
	}
}

func TestCapture620WaitForGroup(t *testing.T) {
	for _, rc := range []int{0, 7} {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		cmd := Harden(exec.CommandContext(ctx, "sh", "-c", fmt.Sprintf("sleep 12 & echo $!; exit %d", rc)), 150*time.Millisecond)
		start := time.Now()
		out, _, err := Capture(ctx, cmd, 64, true)
		cancel()
		if !errors.Is(err, exec.ErrWaitDelay) || time.Since(start) > 2*time.Second {
			t.Fatalf("rc=%d wait: %s %v", rc, out, err)
		}
		child, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil || child <= 1 {
			t.Fatalf("invalid child pid %q", out)
		}
		for i := 0; ; i++ {
			b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", child))
			if os.IsNotExist(err) || len(strings.Fields(string(b))) >= 3 && strings.Fields(string(b))[2] == "Z" {
				break
			}
			if i >= 100 {
				t.Fatalf("child still active after shell exit %d", rc)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}
