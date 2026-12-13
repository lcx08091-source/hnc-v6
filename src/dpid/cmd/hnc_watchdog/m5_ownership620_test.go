package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// On regressions release a reader we actually saw stall so a failing test
// cannot leave a blocked goroutine in the rest of the watchdog suite.
func m5CheckPipe(t *testing.T, path string, lookup func() bool) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	done := make(chan bool, 1)
	go func() { done <- lookup() }()
	select {
	case found := <-done:
		if found {
			t.Error("pipe accepted as state")
		}
	case <-time.After(500 * time.Millisecond):
		t.Errorf("%s blocked watchdog", filepath.Base(path))
		if f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("reader did not exit")
		}
	}
}

func TestM5GuardedReads620(t *testing.T) {
	w := withM5World(t)
	w.proc1(4242, m5NameDpid)
	path := m5Pid("dpid.pid")
	w.write("valid", "4242\n")
	valid := m5Pid("valid")
	if pidfileAlive(valid, m5NameDpid) != 4242 {
		t.Fatal("valid process missing")
	}
	m5CheckPipe(t, path, func() bool { return pidfileAlive(path, m5NameDpid) != 0 })
	m5CheckPipe(t, path, func() bool { return m5LeaseFree(path) })
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		if err := link(valid, path); err != nil {
			t.Fatal(err)
		}
		if pidfileAlive(path, m5NameDpid) != 0 || m5LeaseFree(path) {
			t.Error("linked pidfile or lease used")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	w.write("dpid.pid", strings.Repeat(" ", 128)+"4242")
	if pidfileAlive(path, m5NameDpid) != 0 {
		t.Error("oversized PID accepted")
	}

	log := filepath.Join(w.log, "launcher.log")
	m5CheckPipe(t, log, func() bool { return launcherBroken(time.Now()) })
	w.write("foreign", "Aborted\n")
	if err := os.Symlink(m5Pid("foreign"), log); err != nil {
		t.Fatal(err)
	}
	if launcherBroken(time.Now()) {
		t.Error("linked rescue log triggered direct takeover")
	}
}

func TestM5ScanOwnership620(t *testing.T) {
	w := withM5World(t)
	w.write("dpid_launcher.choice", "direct")
	w.proc1(4444, m5NameDpid)
	superviseDpid()
	if _, err := os.Lstat(m5Pid("dpid.pid")); !os.IsNotExist(err) {
		t.Error("scan wrote dpid.pid before dpid acquired its lock")
	}
	w.write("dpid.pid", "8888\n")
	w.clk.now = w.clk.now.Add(time.Hour)
	superviseDpid()
	if b, _ := os.ReadFile(m5Pid("dpid.pid")); string(b) != "8888\n" {
		t.Errorf("scan replaced dpid.pid: %q", b)
	}
	w.proc1(5555, m5NameLauncher)
	if m5Alive(m5NameLauncher, m5Pid("dpid_guard.pid")) != 5555 {
		t.Error("launcher missing")
	}
	if _, err := os.Lstat(m5Pid("dpid_guard.pid")); !os.IsNotExist(err) {
		t.Error("scan wrote launcher's flock file")
	}
	if err := os.Symlink(m5Pid("dpid.pid"), m5Pid("launcher.pid")); err != nil {
		t.Fatal(err)
	}
	if m5Alive(m5NameLauncher, m5Pid("launcher.pid")) != 5555 {
		t.Error("cannot find launcher with unsafe cache")
	}
	if _, err := os.Readlink(m5Pid("launcher.pid")); err != nil {
		t.Error("scan replaced a symlink")
	}
	if len(w.spawns) != 0 {
		t.Errorf("launched duplicates: %v", w.spawns)
	}
}

func TestM5BusyOwnership620(t *testing.T) {
	for _, tc := range []struct{ mode, lock string }{{"direct", "dpid.lock"}, {"direct", "dpid_guard.pid"}, {"launcher", "dpid_guard.pid"}} {
		t.Run(tc.mode+"_"+tc.lock, func(t *testing.T) {
			w := withM5World(t)
			w.write("dpid_launcher.choice", tc.mode)
			f, err := os.OpenFile(m5Pid(tc.lock), os.O_CREATE|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 4; i++ {
				superviseDpid()
				w.clk.now = w.clk.now.Add(10 * time.Minute)
			}
			if len(w.spawns) != 0 {
				t.Fatalf("live lock and missing pid triggered duplicate startup: %v", w.spawns)
			}
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
			w.makeLive = true
			superviseDpid()
			if tc.mode == "direct" {
				// The legacy test stub writes a speculative PID. Exercise
				// the real startup window before a child publishes its PID.
				if err = os.Remove(m5Pid("dpid.pid")); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 4; i++ {
				w.clk.now = w.clk.now.Add(10 * time.Minute)
				superviseDpid()
			}
			if len(w.spawns) != 1 {
				t.Errorf("expected one recovery after release, got %v", w.spawns)
			}
		})
	}
}

func TestM5DpidLaunchAndReapOwnership620(t *testing.T) {
	root := isolatedWatchdogRuntime(t)
	old := protectDaemonProcessFn
	protectDaemonProcessFn = func(int) {}
	t.Cleanup(func() { protectDaemonProcessFn = old })
	bin := filepath.Join(root, m5NameDpid)
	if err := os.Symlink(shellPath(), bin); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "run", "dpid.pid")
	if err := os.WriteFile(path, []byte("7777\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// The lock can change between the outer decision and the launch guard.
	lease, err := os.Create(filepath.Join(root, "run", "dpid.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if err = syscall.Flock(int(lease.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := spawnDaemon(bin, []string{"-c", "exit 0"}, filepath.Join(root, "child.log"), path); err == nil {
		t.Fatal("launched into a busy dpid.lock")
	}
	if err = lease.Close(); err != nil {
		t.Fatal(err)
	}
	stop := filepath.Join(root, "stop")
	script := "i=0; while [ ! -e \"$1\" ] && [ \"$i\" -lt 100 ]; do sleep .02; i=$((i+1)); done"
	if err := spawnDaemon(bin, []string{"-c", script, "test", stop}, filepath.Join(root, "child.log"), path); err != nil {
		t.Fatal(err)
	}
	spawnedProcsMu.Lock()
	child := spawnedProcs[path]
	spawnedProcsMu.Unlock()
	if child == nil {
		t.Fatal("missing tracked process")
	}
	if b, _ := os.ReadFile(path); string(b) != "7777\n" {
		t.Errorf("spawn replaced other owner's PID: %q", b)
	}
	if got := m5Alive(m5NameDpid, path); got != child.Pid {
		t.Errorf("lost tracked child before self-publication: %d want %d", got, child.Pid)
	}
	// The child can retire its own file; a watchdog cannot assume a
	// remaining numeric PID still identifies the file it saw at exec.
	published := strconv.Itoa(child.Pid) + "\n"
	if err := os.WriteFile(path, []byte(published), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stop, nil, 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for lookupSpawnedProcess(path, child.Pid) != nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if lookupSpawnedProcess(path, child.Pid) != nil {
		t.Fatal("child not reaped")
	}
	if b, _ := os.ReadFile(path); string(b) != published {
		t.Errorf("reaper removed dpid-owned PID: %q", b)
	}
}
