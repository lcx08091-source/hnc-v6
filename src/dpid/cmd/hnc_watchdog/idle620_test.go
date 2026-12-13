//go:build linux && hnc_kernel_vm && hnc_idle_vm && !android

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// 仅在无外接网络、无宿主盘的内核来宾中运行。注入热点状态和脚本回执，
// 使用实际状态机、睡眠、心跳、活动读取、日志轮转和目录清理，不更改时间。
func TestIdleMaintenance620(t *testing.T) {
	mode := os.Getenv("HNC_IDLE_LAB")
	cmd, e := os.ReadFile("/proc/cmdline")
	if e != nil || !strings.Contains(string(cmd), "rdinit=/init") || os.Args[0] != "/wd.test" || (mode != "pilot" && mode != "six") {
		t.Fatal("guest required")
	}
	ifs, e := os.ReadDir("/sys/class/net")
	if e != nil || len(ifs) != 1 || ifs[0].Name() != "lo" {
		t.Fatal("isolated network required")
	}
	if logRotateInterval != 6*time.Hour || intervalIdleProbe != 120*time.Second || intervalProbe != 10*time.Second {
		t.Fatal("unexpected thresholds")
	}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	for _, d := range []string{runDir, logDir, dataDir, binDir} {
		must(os.MkdirAll(d, 0700))
	}
	if !acquireLock() {
		t.Fatal("watchdog lock")
	}
	defer releaseLock()
	start := time.Now()
	if err := syscall.Kill(424242, 0); err != syscall.ESRCH {
		t.Fatalf("not a free PID %v", err)
	}
	files := []struct {
		name, key string
		owned     bool
	}{
		{".stale.424242.A1B2C3", "plan", true},
		{".tc-plan.424242.x5y6z7", "rules", true},
		{fmt.Sprintf(".stale.%d.H8M0k3", os.Getpid()), "plan", false},
		{".stale.424242.q1k0t4", "unknown", false},
	}
	for _, f := range files {
		dir := filepath.Join(runDir, f.name)
		must(os.Mkdir(dir, 0700))
		must(os.WriteFile(filepath.Join(dir, f.key), []byte(f.key), 0600))
	}
	must(os.WriteFile(stateFil, []byte("PENDING\n"), 0600))
	must(os.WriteFile(filepath.Join(dataDir, "rules.json"), []byte(`{"devices":{},"auth_required":true}`), 0600))
	prefix := bytes.Repeat([]byte("x"), logMaxBytes+1)
	must(os.WriteFile(wdLog, prefix, 0600))
	openLog()
	if logFile == nil {
		t.Fatal("log unavailable")
	}
	defer logFile.Close()
	counters := map[string]int{}
	probes := 0
	probeHotspotFn = func() actionResult { probes++; return actionResult{exitCode: 1} }
	runActionFn = func(n string, args ...string) actionResult { counters[n]++; return actionResult{exitCode: 0} }
	ls := newLoopState()
	var workers sync.WaitGroup
	touchMainLoopStep()
	workers.Go(heartbeatLoop)
	defer stopWatchdogWorkers(&workers)
	type measure struct {
		fd, gr        int
		heap, bytes   uint64
		rssKiB, cpuMs int64
	}
	observe := func() measure {
		fd, e := os.ReadDir("/proc/self/fd")
		must(e)
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		var u syscall.Rusage
		must(syscall.Getrusage(syscall.RUSAGE_SELF, &u))
		var sz uint64
		must(filepath.Walk(hncDir, func(p string, st os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if st.Mode().IsRegular() {
				sz += uint64(st.Size())
			}
			return nil
		}))
		return measure{len(fd), runtime.NumGoroutine(), mem.HeapAlloc, sz, int64(u.Maxrss), (u.Utime.Nano() + u.Stime.Nano()) / 1e6}
	}
	report := func(label string) {
		t.Logf("step=%s utc=%s elapsed=%s probes=%d counts=%v measures=%+v", label, time.Now().UTC().Format(time.RFC3339), time.Since(start).Round(time.Millisecond), probes, counters, observe())
	}
	sample := func() {
		body := fmt.Sprintf(`{"ts":%d,"known":true,"hotspot_active":false,"clients_online":0,"level":"hotspot_off","screen_on":false,"screen_known":true,"webui_active":false}`, time.Now().Unix())
		must(wdWriteAtomic(filepath.Join(runDir, "activity.json"), []byte(body), 0600))
	}
	tick := func(expected time.Duration) {
		t.Helper()
		if watchdogShouldStop() {
			t.Fatal("unexpected stop")
		}
		st := readState()
		if st.kind != statePending {
			t.Fatal("state", st)
		}
		ls.firstRound = false
		touchMainLoopStep()
		got := ls.tick(st)
		touchMainLoopStep()
		if got != expected {
			t.Fatalf("tick got %s want %s", got, expected)
		}
		if time.Since(start) > 25*time.Second {
			stat, e := os.Stat(hbFile)
			must(e)
			if age := time.Since(stat.ModTime()); age < 0 || age > 45*time.Second {
				t.Fatalf("heartbeat age=%v", age)
			}
		}
	}
	pause := func(wake bool) {
		t.Helper()
		beginMainLoopSleep(ls.currentInterval)
		from := time.Now()
		if wake {
			time.AfterFunc(time.Second, wakeMain)
		}
		ok, hit := sleepOrWake(ls.currentInterval)
		endMainLoopSleep()
		dur := time.Since(from)
		if !ok || hit != wake || wake && dur > 12*time.Second || !wake && (dur < ls.currentInterval || dur > ls.currentInterval+15*time.Second) {
			t.Fatalf("sleep got %v %v %v expected %v wake=%v", ok, hit, dur, ls.currentInterval, wake)
		}
	}
	checkFiles := func(done bool) {
		t.Helper()
		for _, f := range files {
			dir := filepath.Join(runDir, f.name)
			if done && f.owned {
				if _, e := os.Lstat(dir); !os.IsNotExist(e) {
					t.Fatalf("retained %s err=%v", f.name, e)
				}
			} else {
				b, e := os.ReadFile(filepath.Join(dir, f.key))
				must(e)
				if string(b) != f.key {
					t.Fatal("changed private content", f.name)
				}
			}
		}
		if done {
			b, e := os.ReadFile(wdLog + ".1")
			must(e)
			if !bytes.HasPrefix(b, prefix) {
				t.Fatal("rotated contents")
			}
			st, e := os.Stat(wdLog)
			must(e)
			if st.Size() < 1 || st.Size() >= int64(logMaxBytes) {
				t.Fatal("active log not resumed")
			}
		} else if _, e := os.Stat(wdLog + ".1"); !os.IsNotExist(e) {
			t.Fatal("early rotation", e)
		}
	}
	tick(10 * time.Second)
	report("unknown")
	sample()
	pause(false)
	tick(120 * time.Second)
	report("fresh")
	pause(false)
	tick(10 * time.Second)
	report("expired")
	sample()
	pause(false)
	tick(120 * time.Second)
	report("restored")
	pause(true)
	report("wake")
	checkFiles(false)
	runtime.GC()
	pre := observe()
	initial := ls.lastLogRotate
	if mode == "six" {
		for i := 1; ls.lastLogRotate.Equal(initial); i++ {
			sample()
			tick(120 * time.Second)
			done := !ls.lastLogRotate.Equal(initial)
			checkFiles(done)
			if i%5 == 0 || done {
				report(fmt.Sprintf("idle-%d", i))
			}
			if time.Since(start) > 6*time.Hour+6*time.Minute {
				t.Fatal("maintenance delayed")
			}
			if done {
				break
			}
			pause(false)
		}
		if time.Since(initial) < 6*time.Hour || counters["rotate_logs"] != 1 || counters["prune_dup_hotspotd"] < 30 || counters["prune_dup_hotspotd"] > 38 || probes < 177 || probes > 189 {
			t.Fatal("budget", time.Since(initial), counters, probes)
		}
	}
	beginMainLoopSleep(120 * time.Second)
	stopped := time.Now()
	time.AfterFunc(time.Second, cancelWatchdog)
	ok, hit := sleepOrWake(120 * time.Second)
	endMainLoopSleep()
	workers.Wait()
	if ok || hit || time.Since(stopped) > 8*time.Second {
		t.Fatal("slow cancellation")
	}
	runtime.GC()
	end := observe()
	if end.fd > pre.fd+2 || end.gr > pre.gr+3 || end.bytes > pre.bytes+1<<20 || end.heap > pre.heap+4<<20 {
		t.Fatal("resource growth", pre, end)
	}
	report("closed")
}
