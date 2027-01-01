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

// 补拉前按真实参数识别常驻职责。伪进程表同时覆盖 PID 核验和无登记扫描。
func TestWatchdogSkipsMaintenanceProcesses(t *testing.T) {
	dir := isolatedWatchdogRuntime(t)
	w := withM5World(t)
	w.write("dpid_launcher.choice", "direct")
	d := httpdDaemon()
	d.binPath = filepath.Join(dir, "hnc_httpd")
	d.pidFile = filepath.Join(dir, "run/httpd.pid")
	if err := os.WriteFile(d.binPath, nil, 0700); err != nil {
		t.Fatal(err)
	}
	oldProc, oldDNS, oldSpawn := wdProcRoot, dnsTakeoverRemoveFn, spawnDaemonFn
	oldProbe, oldProtect := httpdHealthProbeEnabled, protectDaemonProcessFn
	oldPIDs, oldRestart := protectedPIDs, lastRestart
	t.Cleanup(func() {
		wdProcRoot, dnsTakeoverRemoveFn, spawnDaemonFn = oldProc, oldDNS, oldSpawn
		httpdHealthProbeEnabled, protectDaemonProcessFn = oldProbe, oldProtect
		protectedPIDs, lastRestart = oldPIDs, oldRestart
	})
	wdProcRoot, httpdHealthProbeEnabled = w.proc, false
	protectedPIDs, lastRestart = map[int]struct{}{}, map[string]time.Time{}
	dns, starts, protected := 0, 0, 0
	dnsTakeoverRemoveFn = func() { dns++ }
	protectDaemonProcessFn = func(pid int) { protected = pid }
	spawnDaemonFn = func(string, []string, string, string) error { starts++; return nil }

	me := os.Getpid()
	w.proc1(me, d.binPath, "--dpi-rules-update=check")
	if err := os.WriteFile(d.pidFile, []byte(strconv.Itoa(me)), 0600); err != nil {
		t.Fatal(err)
	}
	w.proc1(810001, d.binPath, "-hnc-dir", dir, "-dpi-rules-update", "check")
	w.proc1(810002, m5NameDpid, "-check-rules=config.json")
	w.proc1(810003, m5NameDpid, "-check-rules", "config.json")
	w.proc1(810004, m5NameDpid, "-config", "cfg", "-manual-rebind", "auto")
	w.proc1(810005, m5NameDpid, "-lock-rules")
	w.proc1(810006, m5NameDpid, "-merge-blocklist=cfg")
	w.write("dpid.pid", "810002")
	ensureDaemonRunning(d)
	superviseDpid()
	if dns != 1 || starts != 1 || protected != 0 || len(w.spawns) != 1 {
		t.Errorf("只有临时命令时，DNS 恢复=%d，HTTP 补拉=%d，保护 PID=%d，dpid 补拉=%v", dns, starts, protected, w.spawns)
	}

	w.proc1(820001, d.binPath, "--hnc-dir="+dir, "-no-tls", "-port", "8443")
	w.proc1(820002, m5NameDpid, "-config", "/path with spaces/-check-rules")
	ensureDaemonRunning(d)
	superviseDpid()
	if p, err := os.ReadFile(d.pidFile); err != nil || string(p) != "820001" || protected != 820001 {
		t.Errorf("未认领常驻 HTTP，登记=%q 保护 PID=%d，错误=%v", p, protected, err)
	}
	if pid := m5Alive(m5NameDpid, m5Pid("dpid.pid")); pid != 820002 || dns != 1 || starts != 1 || len(w.spawns) != 1 {
		t.Errorf("常驻进程已就绪，dpid=%d，DNS 恢复=%d，补拉 HTTP=%d dpid=%v", pid, dns, starts, w.spawns)
	}
}
