//go:build linux && !android

package runfs

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The writer and the garbage collector must agree on the scratch layout even
// if the plan is interrupted while checking a concurrent accounting refresh.
func TestInterruptedPlanCounterSnapshot(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run")
	for _, sub := range []string{"bin", "run", "data"} {
		scratchOK(t, os.Mkdir(filepath.Join(dir, sub), 0700))
	}
	write := func(name, data string) {
		t.Helper()
		scratchOK(t, os.WriteFile(filepath.Join(dir, name), []byte(data), 0600))
	}
	guard, err := os.ReadFile("../../../bin/json_guard.sh")
	scratchOK(t, err)
	write("bin/json_guard.sh", string(guard))
	write("data/rules.json", `{"devices":{"0a:40:44:bb:42:04":{"mark_id":1,"down_mbps":8}}}`)
	stamp := time.Now().Unix()
	row := `{"0a:40:44:bb:42:04":{"ip":"192.168.43.5","iface":"wlan2","last_seen":%d,"rx_bytes":%d}}`
	write("data/devices.json", fmt.Sprintf(row, stamp, 0))
	write("next", fmt.Sprintf(row, stamp, 51))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// Signal only this dedicated shell after the second copy was validated.
	cmd := exec.CommandContext(ctx, "sh", "-c", `
sh() {
    command sh "$@" || return 1
    case "$2" in
        */live) mv "$HNC_DIR/next" "$HNC_DIR/data/devices.json" ;;
        *) if [ ! -f "$HNC_DIR/next" ]; then kill -KILL "$$"; fi ;;
    esac
}
. ../../../bin/tc_restore_plan.sh
`, "plan", "wlan2", "--repairs-app")
	cmd.Env = append(os.Environ(), "HNC_DIR="+dir)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err == nil || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("plan did not reach refresh: %v %s", err, out)
	}
	dirs, err := os.ReadDir(run)
	scratchOK(t, err)
	if len(dirs) != 1 || !dirs[0].IsDir() {
		t.Fatalf("missing interrupted plan: %v", dirs)
	}
	now := time.Now()
	for _, check := range []struct {
		after   time.Duration
		removed int
	}{{0, 0}, {scratchAge + time.Minute, 1}, {2 * scratchAge, 0}} {
		got, err := PruneScratch(run, now.Add(check.after))
		scratchOK(t, err)
		if got != check.removed {
			t.Fatalf("after %s removed %d, want %d", check.after, got, check.removed)
		}
	}
	dirs, err = os.ReadDir(run)
	scratchOK(t, err)
	if len(dirs) != 0 {
		t.Fatalf("stale plan: %v", dirs)
	}
}
