package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"hnc.io/dpid/safeexec"
)

const (
	// Full tc/xtables dumps can cover both address families. A truncated
	// prefix is never usable as a negative or positive health observation.
	wdDumpLimit    = 1 << 20
	wdControlLimit = 64 << 10
)

// Root probes never search the inherited PATH. Match the bundled tc
// preference in tc_manager.sh. Keep Android's system symlinks (toybox and
// xtables multicall) and require regular executables for module copies.
func resolveSysBinPath(name string) string {
	if name == "" {
		return ""
	}
	if filepath.IsAbs(name) && name == shellPath() {
		return name
	}
	base := filepath.Base(name)
	switch base {
	case "tc", "iptables", "ip6tables":
	default:
		return ""
	}
	explicit := strings.ContainsRune(name, '/')
	usable := func(path string) bool {
		if explicit && name != path {
			return false
		}
		stat := os.Stat
		if filepath.Dir(path) == binDir {
			stat = os.Lstat
		}
		st, err := stat(path)
		return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0
	}
	if base == "tc" {
		for _, path := range []string{binDir + "/hnc_tc", binDir + "/tc"} {
			if usable(path) {
				return path
			}
		}
	}
	for _, dir := range []string{"/system/bin", "/system/xbin", "/vendor/bin", "/product/bin", "/system_ext/bin", binDir, "/sbin", "/usr/sbin", "/bin", "/usr/bin"} {
		if path := dir + "/" + base; usable(path) {
			return path
		}
	}
	return ""
}

// The command has already been isolated with safeexec.Harden. Only a
// complete, normally exited command can supply an exit code and output.
// Combined stderr is needed for xtables' wait-option and lock diagnostics.
func watchdogCapture(ctx context.Context, cmd *exec.Cmd, limit int, combined bool) ([]byte, int, error) {
	out, over, err := safeexec.Capture(ctx, cmd, limit, combined)
	if ctx.Err() != nil {
		return nil, -1, ctx.Err()
	}
	if over {
		return nil, -1, errors.New("watchdog command exceeded output limit")
	}
	if err == nil {
		return out, 0, nil
	}
	var ee *exec.ExitError
	if errors.Is(err, exec.ErrWaitDelay) || !errors.As(err, &ee) || ee.ExitCode() < 0 {
		return nil, -1, err
	}
	return out, ee.ExitCode(), err
}
