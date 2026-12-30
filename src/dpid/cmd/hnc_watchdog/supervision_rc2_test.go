package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// 冷却只约束进程重启。即便暂时没有可执行文件，也要让设备回到系统 DNS。
func TestHTTPDExitBeforeRelaunchChecks(t *testing.T) {
	dir := isolatedWatchdogRuntime(t)
	d := httpdDaemon()
	d.binPath = filepath.Join(dir, "hnc_httpd")
	d.pidFile = filepath.Join(dir, "run", "httpd.pid")
	oldProc, oldDNS, oldSpawn := wdProcRoot, dnsTakeoverRemoveFn, spawnDaemonFn
	wdProcRoot = dir
	var cleanup, spawned int
	dnsTakeoverRemoveFn = func() { cleanup++ }
	spawnDaemonFn = func(string, []string, string, string) error {
		spawned++
		return nil
	}
	lastRestartMu.Lock()
	original := lastRestart
	lastRestart = make(map[string]time.Time)
	lastRestartMu.Unlock()
	t.Cleanup(func() {
		wdProcRoot, dnsTakeoverRemoveFn, spawnDaemonFn = oldProc, oldDNS, oldSpawn
		lastRestartMu.Lock()
		lastRestart = original
		lastRestartMu.Unlock()
	})

	ensureDaemonRunning(d)
	if cleanup != 1 || spawned != 0 {
		t.Errorf("missing program: cleanup=%d spawn=%d", cleanup, spawned)
	}
	if err := os.Symlink(shellPath(), d.binPath); err != nil {
		t.Fatal(err)
	}
	if !cooldownOK(d.name, d.cooldown) {
		t.Fatal("missing program consumed restart allowance")
	}
	ensureDaemonRunning(d)
	if cleanup != 2 || spawned != 0 {
		t.Errorf("restart cooldown: cleanup=%d spawn=%d", cleanup, spawned)
	}
	d.cooldown = 0
	ensureDaemonRunning(d)
	if cleanup != 3 || spawned != 1 {
		t.Errorf("restart ready: cleanup=%d spawn=%d", cleanup, spawned)
	}
	cancelWatchdog()
	ensureDaemonRunning(d)
	if cleanup != 3 || spawned != 1 {
		t.Errorf("already stopping: cleanup=%d spawn=%d", cleanup, spawned)
	}
}

// 使用真实短进程并同步回收，避免将旧回收器的消息算到新实例头上。
func TestDaemonReapWakesOnlyCurrentInstance(t *testing.T) {
	for _, state := range []string{"running", "replaced", "stopping", "paused", "switching"} {
		t.Run(state, func(t *testing.T) {
			root := isolatedWatchdogRuntime(t)
			pidFile := filepath.Join(root, "run", "httpd.pid")
			old := linkWake
			linkWake = make(chan struct{}, 1)
			t.Cleanup(func() { linkWake = old })
			switch state {
			case "stopping":
				cancelWatchdog()
			case "paused":
				if err := os.MkdirAll(filepath.Dir(pausePath), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(pausePath, []byte("pausing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "switching":
				if err := os.Mkdir(filepath.Join(root, ".hnc-sync-v1"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(shellPath(), "-c", "exit 0")
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			p := cmd.Process
			if state == "replaced" {
				var err error
				p, err = os.FindProcess(os.Getpid())
				if err != nil {
					_ = cmd.Wait()
					t.Fatal(err)
				}
				defer p.Release()
			}
			trackSpawnedProcess(pidFile, p)
			defer untrackSpawnedProcess(pidFile, p)
			err := os.WriteFile(pidFile, []byte(strconv.Itoa(p.Pid)), 0600)
			reapDaemon(cmd, pidFile)
			if err != nil {
				t.Fatal(err)
			}
			if state == "replaced" {
				raw, err := os.ReadFile(pidFile)
				if err != nil || string(raw) != strconv.Itoa(p.Pid) || lookupSpawnedProcess(pidFile, p.Pid) != p {
					t.Fatal("old instance removed replacement")
				}
			} else if lookupSpawnedProcess(pidFile, p.Pid) != nil {
				t.Fatal("child still tracked")
			}
			if count := len(linkWake); (count == 1) != (state == "running") {
				t.Fatalf("wake messages=%d", count)
			}
		})
	}
}
