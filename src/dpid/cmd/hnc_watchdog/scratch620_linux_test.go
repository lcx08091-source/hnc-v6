package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestScratch620Maintenance(t *testing.T) {
	const dead = 4194304 // Linux PID 最大值的开区间边界
	if err := syscall.Kill(dead, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("预期不存在的 PID 仍可用: %v", err)
	}
	clk := &fakeClock{now: time.Now()}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	old := wdLogPath
	wdLogPath = filepath.Join(natRunDir, "watchdog.log")
	t.Cleanup(func() { wdLogPath = old })
	makeDir := func(name, file string) string {
		t.Helper()
		dir := filepath.Join(natRunDir, name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, file)
		if err := os.WriteFile(path, []byte("snapshot"), 0600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	present := func(dir string, want bool) {
		t.Helper()
		_, err := os.Lstat(dir)
		if (want && err != nil) || (!want && !errors.Is(err, os.ErrNotExist)) {
			t.Errorf("保留 %s 应为 %t, 实际 Lstat: %v", dir, want, err)
		}
	}
	stale := makeDir(fmt.Sprintf(".stale.%d.aB3d56", dead), "clients")
	plan := makeDir(fmt.Sprintf(".tc-plan.%d.cD78e0", dead), "rules")
	live := makeDir(fmt.Sprintf(".stale.%d.aB3d56", os.Getpid()), "scan")
	legacy := makeDir(".tc-plan.aB3d56", "rules")
	ls := newLoopState()
	tick := func(d time.Duration) { clk.now = clk.now.Add(d); ls.tick(wdState{kind: stateUnavailable}) }
	tick(logRotateInterval - time.Minute)
	present(stale, true)
	present(plan, true)
	tick(2 * time.Minute)
	present(stale, false)
	present(plan, false)
	present(live, true)
	present(legacy, true)
	later := makeDir(fmt.Sprintf(".stale.%d.eF0g12", dead), "seen")
	tick(time.Minute)
	present(later, true)
	if got := rec.counts["rotate_logs"]; got != 1 {
		t.Fatalf("日志轮转次数为 %d", got)
	}
}
