package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/safeexec"
)

// Some cold replays need dozens of seconds. Keep the long budget below
// mainLoopHbMaxStale (including pipe drain); short unrelated calls retain
// their existing deadlines.
const restoreScriptTimeout = 80 * time.Second

func watchdogActionTimeout(name string) time.Duration {
	switch name {
	case "full_init", "full_restore", "restore_rules", "restore_aux", "migrate":
		return restoreScriptTimeout
	default:
		return actionTimeout
	}
}

func invokeAction(ctx context.Context, root, driver, name string, args ...string) actionResult {
	argv := append([]string{driver, "action", name}, args...)
	cmd := safeexec.Harden(exec.CommandContext(ctx, shellPath(), argv...), 2*time.Second)
	cmd.Env = append(os.Environ(), "HNC_DIR="+root, "HNC="+root, "HNC_WATCHDOG_GO=1")
	out, over, err := safeexec.Capture(ctx, cmd, 64<<10, false)
	rc := 0
	switch {
	case ctx.Err() != nil:
		return actionResult{exitCode: -1, err: fmt.Errorf("action %s: %w", name, ctx.Err())}
	case over:
		return actionResult{exitCode: -1, err: fmt.Errorf("action %s output exceeds budget", name)}
	case errors.Is(err, exec.ErrWaitDelay):
		// The parent exited but descendants still held the action pipe.
		// Do not use its stdout to acknowledge the transition.
		return actionResult{exitCode: -1, err: err}
	case err != nil:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() < 0 {
			return actionResult{exitCode: -1, err: err}
		}
		rc = ee.ExitCode()
	}
	return actionResult{exitCode: rc, stdout: strings.TrimSpace(string(out))}
}

// Runtime snapshots are ordinary files. A damaged run/ must not stop the
// main loop on open(2) of a FIFO or an unbounded read from a device.
func readWDFile(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, fmt.Errorf("invalid %s", filepath.Base(path))
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	now, err := f.Stat()
	if err != nil || !now.Mode().IsRegular() || !os.SameFile(st, now) {
		return nil, errors.New("runtime file changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s exceeds size limit", filepath.Base(path))
	}
	return b, nil
}

type pendingRecovery struct {
	iface string
	idx   int
	stage string
}

func pendingForGeneration(iface string, idx int) pendingRecovery {
	if !validWDInterface(iface) || idx <= 0 {
		return pendingRecovery{}
	}
	b, err := readWDFile(filepath.Join(natRunDir, "watchdog_restore_pending"), 96)
	if err != nil {
		return pendingRecovery{}
	}
	parts := strings.Split(strings.TrimSuffix(string(b), "\n"), " ")
	if len(parts) != 3 || parts[0] != iface || parts[1] != strconv.Itoa(idx) {
		return pendingRecovery{}
	}
	switch parts[2] {
	case "core", "tc_init", "security", "isolation", "offload", "app", "aux":
		return pendingRecovery{iface: iface, idx: idx, stage: parts[2]}
	}
	return pendingRecovery{}
}

type auxiliaryRecovery struct {
	task  pendingRecovery
	since time.Time
	delay time.Duration
}

func (job pendingRecovery) core() bool { return job.stage == "core" || job.stage == "tc_init" }

// Auxiliary failures do not justify rebuilding working network queues or
// spending a slot from the throttle for full restores. The script owns and
// clears the marker. A successful exit with unchanged pending work backs off.
func (r *auxiliaryRecovery) resume(job pendingRecovery) {
	if job != r.task {
		*r = auxiliaryRecovery{task: job}
	}
	if job.stage == "" || job.core() {
		return
	}
	now := nowFn()
	if !now.Before(r.since) && now.Sub(r.since) < r.delay {
		return
	}
	if cleanupRulesMarkerActive(natRunDir, now) || readPositiveIfIndex(job.iface) != job.idx {
		return
	}
	res := runActionFn("restore_aux", job.iface, strconv.Itoa(job.idx))
	touchMainLoopStep()
	if res.exitCode == 0 && res.err == nil && pendingForGeneration(job.iface, job.idx).stage == "" {
		*r = auxiliaryRecovery{}
		wakeAppLimitLoop()
		return
	}
	r.since = nowFn()
	r.delay = min(max(time.Minute, r.delay*2), 15*time.Minute)
	logf("auxiliary restore %s on %s/%d pending rc=%d err=%v retry=%s", job.stage, job.iface, job.idx, res.exitCode, res.err, r.delay)
}

// A completed negative probe belongs to a single AP generation. Preserve
// dirty notifications while HTB is unavailable, and retry as soon as that
// conclusion expires or the interface changes.
func appQueuesUnavailable(runPath string, now time.Time) bool {
	b, err := readWDFile(filepath.Join(runPath, "capabilities.json"), 256<<10)
	if err != nil {
		return false
	}
	var probe struct {
		Complete  bool   `json:"probe_complete"`
		HTB       *bool  `json:"tc_htb"`
		Iface     string `json:"probe_iface"`
		Index     int    `json:"probe_ifindex"`
		Generated int64  `json:"generated_at"`
	}
	if json.Unmarshal(b, &probe) != nil || !probe.Complete || probe.HTB == nil || *probe.HTB || probe.Index <= 0 || !validWDInterface(probe.Iface) {
		return false
	}
	age := now.Sub(time.Unix(probe.Generated, 0))
	state := appQosStateFn()
	return age >= 0 && age <= capProbeEvery && state.kind == stateActive && state.iface == probe.Iface && readPositiveIfIndex(probe.Iface) == probe.Index
}
