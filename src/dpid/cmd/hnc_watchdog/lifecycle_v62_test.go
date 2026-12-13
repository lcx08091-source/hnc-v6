package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func leaseRuntime(t *testing.T) string {
	t.Helper()
	root := isolatedWatchdogRuntime(t)
	hb := wdHeartbeatPath
	wdHeartbeatPath = filepath.Join(root, "run", "watchdog.heartbeat")
	t.Cleanup(func() { releaseLock(); wdHeartbeatPath = hb })
	return root
}

func TestWatchdogExclusiveRuntime(t *testing.T) {
	root := leaseRuntime(t)
	pid := filepath.Join(root, "run", "watchdog.pid")
	if !acquireLock() {
		t.Fatal("first launch failed")
	}
	if err := os.Remove(pid); err != nil {
		t.Fatal(err)
	}
	if acquireLock() {
		t.Fatal("deleting a display pidfile defeated single-instance ownership")
	}
	touchMainLoopStep()
	if !heartbeatTickOnce() {
		t.Fatal("display pid repair failed")
	}
	if b, err := os.ReadFile(pid); err != nil || string(b) != strconv.Itoa(os.Getpid()) {
		t.Fatal("display pidfile not repaired")
	}
	releaseLock()
	if !acquireLock() {
		t.Fatal("could not start after releasing ownership")
	}
	if err := os.WriteFile(pid, []byte("99999999"), 0600); err != nil {
		t.Fatal(err)
	}
	releaseLock()
	if b, err := os.ReadFile(pid); err != nil || string(b) != "99999999" {
		t.Fatal("release removed another owner's pid")
	}
}

func TestWatchdogNoSymlinkWrites(t *testing.T) {
	root := leaseRuntime(t)
	sentinel := filepath.Join(root, "external")
	if err := os.WriteFile(sentinel, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	pid := filepath.Join(root, "run", "watchdog.pid")
	for _, path := range []string{pid, wdHeartbeatPath} {
		if err := os.Symlink(sentinel, path); err != nil {
			t.Fatal(err)
		}
	}
	if acquireLock() {
		t.Error("accepted linked pidfile")
	}
	touchMainLoopStep()
	if heartbeatTickOnce() {
		t.Error("confirmed write through heartbeat link")
	}
	if b, err := os.ReadFile(sentinel); err != nil || string(b) != "preserve" {
		t.Errorf("external destination changed: %q", b)
	}
	if err := os.Remove(wdHeartbeatPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(wdHeartbeatPath, 0700); err != nil {
		t.Fatal(err)
	}
	if heartbeatTickOnce() {
		t.Error("reported success on failed heartbeat write")
	}
}

func TestWatchdogPauseEvenWithBrokenLink(t *testing.T) {
	root := isolatedWatchdogRuntime(t)
	if err := os.Mkdir(filepath.Dir(pausePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "missing"), pausePath); err != nil {
		t.Fatal(err)
	}
	if !watchdogShouldStop() {
		t.Fatal("invalid pause marker still allows startup")
	}
}

func TestWatchdogReapsShortLivedDaemon(t *testing.T) {
	root := isolatedWatchdogRuntime(t)
	old := protectDaemonProcessFn
	protected := 0
	protectDaemonProcessFn = func(int) { protected++ }
	t.Cleanup(func() { protectDaemonProcessFn = old })
	pidfile := filepath.Join(root, "run", "child.pid")
	output := filepath.Join(root, "child.log")
	if err := spawnDaemon(shellPath(), []string{"-c", "sleep 0.08"}, output, pidfile); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(pidfile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(b))
	if err != nil || pid <= 1 {
		t.Fatalf("invalid pid %q", b)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (lookupSpawnedProcess(pidfile, pid) != nil || syscall.Kill(pid, 0) == nil) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("child still exists: %v", err)
	}
	if lookupSpawnedProcess(pidfile, pid) != nil {
		t.Error("closed child still tracked")
	}
	if _, err := os.Stat(pidfile); !os.IsNotExist(err) {
		t.Error("orphan pidfile after child exit")
	}
	if protected != 1 {
		t.Errorf("process protection attempted %d times", protected)
	}
	if err := os.Symlink(output, pidfile+".link"); err != nil {
		t.Fatal(err)
	}
	if err := spawnDaemon(shellPath(), []string{"-c", "exit 0"}, output, pidfile+".link"); err == nil {
		t.Fatal("launched with unsafe pidfile")
	}
}

// 固定本次启动的 /proc 目录。数字 PID 复用后，原目录不会指向新进程。
// 发信号前先确认父子关系和进程组，防止脚本提前退出导致取消测试空过。
func watchHelperExit(t *testing.T, pid, parent, group int) func() bool {
	t.Helper()
	proc, err := os.OpenRoot(filepath.Join(wdProcRoot, strconv.Itoa(pid)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proc.Close() })
	read := func() (state string, ppid, pgid int) {
		t.Helper()
		b, err := proc.ReadFile("stat")
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			return "", 0, 0
		}
		if err != nil {
			t.Fatalf("helper %d stat: %v", pid, err)
		}
		// comm 中也可能有空格和右括号。
		s := string(b)
		end := strings.LastIndexByte(s, ')')
		if end < 0 {
			t.Fatalf("helper %d malformed stat: %q", pid, s)
		}
		if _, err := fmt.Sscan(s[end+1:], &state, &ppid, &pgid); err != nil {
			t.Fatalf("helper %d malformed stat: %v", pid, err)
		}
		return
	}
	exited := func(state string) bool { return state == "" || state == "Z" || state == "X" }
	if state, ppid, pgid := read(); exited(state) || ppid != parent || pgid != group {
		t.Fatalf("helper %d state=%q ppid=%d want %d pgid=%d want %d", pid, state, ppid, parent, pgid, group)
	}
	return func() bool {
		state, _, _ := read()
		return exited(state)
	}
}

// 在独立的测试进程中发送真实信号。
// 测试不访问生产路径、不写 cgroup，也不探测设备或网络。
func TestWatchdogProcessLeaseAndSignal(t *testing.T) {
	const key = "HNC_TEST_WD_LEASE_HELPER"
	if root := os.Getenv(key); root != "" {
		if b, err := readWDFile(filepath.Join(root, "marker"), 32); err != nil || string(b) != "isolated watchdog test" {
			t.Fatal("invalid fixture")
		}
		watchdogRuntimeDir = root
		pausePath = filepath.Join(root, "pause")
		stopSignals := handleSignals()
		defer stopSignals()
		if !acquireLock() {
			t.Fatal("cannot own runtime")
		}
		defer releaseLock()
		var workers sync.WaitGroup
		result := make(chan error, 1)
		workers.Go(func() {
			result <- runBoundedShellScript(10*time.Second, filepath.Join(root, "helper.sh"), filepath.Join(root, "child"))
		})
		select {
		case <-stopCh:
		case <-time.After(8 * time.Second):
			t.Fatal("missing termination")
		}
		stopWatchdogWorkers(&workers)
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected cancellation, got %v", err)
			}
		default:
			t.Fatal("returned before waiting for helper")
		}
		return
	}
	root := leaseRuntime(t)
	if err := os.WriteFile(filepath.Join(root, "marker"), []byte("isolated watchdog test"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "helper.sh"), []byte("sleep 10 & echo \"$$ $!\" > \"$1\"; wait\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWatchdogProcessLeaseAndSignal$")
	child.Env = append(os.Environ(), key+"="+root)
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			_ = child.Process.Signal(syscall.SIGTERM)
			_ = child.Wait()
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	var shell, grandchild int
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(filepath.Join(root, "child"))
		if n, _ := fmt.Sscan(string(data), &shell, &grandchild); n == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if shell <= 1 || grandchild <= 1 {
		t.Fatal("child command never started")
	}
	if err := os.Remove(filepath.Join(root, "run", "watchdog.pid")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wdHeartbeatPath, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	if acquireLock() {
		t.Fatal("accepted simultaneous startup against live lease")
	}
	shellExited := watchHelperExit(t, shell, child.Process.Pid, shell)
	grandchildExited := watchHelperExit(t, grandchild, shell, shell)
	if err := child.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	if !shellExited() {
		t.Fatalf("direct helper %d survived watchdog stop", shell)
	}
	if !acquireLock() {
		t.Fatal("runtime lock not released")
	}
	// cmd.Wait 只回收直接子进程。组内 sleep 收到 SIGKILL 后仍需内核调度
	// 才会退出。沿用 safeexec 的 500ms 上限，远短于脚本中 sleep 的 10s。
	deadline = time.Now().Add(500 * time.Millisecond)
	for !grandchildExited() {
		if !time.Now().Before(deadline) {
			t.Fatalf("transient helper %d survived watchdog stop (group %d)", grandchild, shell)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestWatchdogOldOwnerDoesNotPublishInReplacedRun(t *testing.T) {
	root := leaseRuntime(t)
	if !acquireLock() {
		t.Fatal("cannot start")
	}
	run := filepath.Join(root, "run")
	if err := os.Rename(run, filepath.Join(root, "previous")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(run, 0700); err != nil {
		t.Fatal(err)
	}
	pid := filepath.Join(run, "watchdog.pid")
	if err := os.WriteFile(pid, []byte("71"), 0600); err != nil {
		t.Fatal(err)
	}
	touchMainLoopStep()
	if heartbeatTickOnce() || !watchdogShouldStop() {
		t.Fatal("continued after run generation changed")
	}
	releaseLock()
	if b, err := os.ReadFile(pid); err != nil || string(b) != "71" {
		t.Fatal("overwrote replacement pid")
	}
	if _, err := os.Stat(wdHeartbeatPath); !os.IsNotExist(err) {
		t.Fatal("heartbeat published to a different generation")
	}
}
