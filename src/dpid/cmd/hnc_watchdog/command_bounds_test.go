package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeProbeRejectsInheritedSearchPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	for _, tool := range []string{"iptables", "ip6tables", "tc"} {
		inherited := filepath.Join(dir, tool)
		if err := os.WriteFile(inherited, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
		if p := resolveSysBinPath(tool); p == inherited {
			t.Errorf("trusted %s from inherited PATH", tool)
		}
		if p := resolveIptablesBin(tool); p == inherited {
			t.Errorf("M4 trusted %s from inherited PATH", tool)
		}
	}
	for _, name := range []string{"../bin/tc", "./tc", filepath.Join(dir, "tc")} {
		if p := resolveSysBinPath(name); p != "" {
			t.Errorf("unsafe explicit path %q => %q", name, p)
		}
	}
}

func TestNativeProbeOutputCannotConfirmHealth(t *testing.T) {
	out, rc, err := execCommandFn(shellPath(), "-c", "head -c 4194305 /dev/zero")
	if rc >= 0 || err == nil || len(out) != 0 {
		t.Errorf("native oversized output: n=%d rc=%d err=%v", len(out), rc, err)
	}
	stdout, stderr, rc, err := execIptablesRaw(context.Background(), shellPath(), "-c", "head -c 4194305 /dev/zero >&2")
	if rc >= 0 || err == nil || len(stdout)+len(stderr) != 0 {
		t.Errorf("M4 oversized output: n=%d rc=%d err=%v", len(stdout)+len(stderr), rc, err)
	}
	_, _, rc, err = execIptablesRaw(context.Background(), shellPath(), "-c", "echo 'unknown option' >&2; exit 2")
	if rc != 2 || err == nil {
		t.Errorf("expected real nonzero exit code, got %d %v", rc, err)
	}
	if _, err := runStatsAllOverrideCmd(context.Background(), ":"); err == nil {
		t.Error("treated shell built-in as a stats executable")
	}
}

func TestNativeProbeTimeoutDoesNotRetry(t *testing.T) {
	old := execCommandFn
	t.Cleanup(func() { execCommandFn = old })
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, os.ErrPermission} {
		calls := 0
		execCommandFn = func(string, ...string) (string, int, error) { calls++; return "", -1, cause }
		_, rc, err := execSysCmd("iptables", "-S", "HNC_MARK")
		if rc != -1 || !errors.Is(err, cause) || calls != 1 {
			t.Errorf("cause=%v calls=%d err=%v", cause, calls, err)
		}
	}
	execCommandFn = func(string, ...string) (string, int, error) {
		return "iptables: Permission denied (you must be root)", 1, os.ErrPermission
	}
	if _, rc := iptablesDumpChain("HNC_MARK"); rc != natHealthUnknown {
		t.Errorf("permission error treated as lost chain: %d", rc)
	}
}

func TestNativeProbeDoesNotTrustPipeHeldByHelper(t *testing.T) {
	before := time.Now()
	out, rc, err := execCommandFn(shellPath(), "-c", "sleep 2 & echo -N HNC_MARK; exit 1")
	if err == nil || rc >= 0 || out != "" || time.Since(before) > 3*time.Second {
		t.Fatalf("incomplete response trusted: out=%q rc=%d err=%v", out, rc, err)
	}
}
