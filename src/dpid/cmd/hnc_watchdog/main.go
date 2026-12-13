// hnc_watchdog — rc30.1 / v6.0 Vector
//
// Static Go replacement for the main loop and process management portions
// of bin/watchdog.sh. The shell script itself remains in the module as
// `watchdog.sh action <name>`, invoked by this binary to run individual
// business actions (full_restore, full_init, migrate, tc_uplink_healthy,
// etc.) against iptables/tc. The shell business logic has been hardened over
// many rc cycles on real devices and is not worth rewriting in Go. The
// checks that decide when to act (hotspot probe, rules health, uplink) live
// only in Go since v5.33 (native.go).
//
// v6.0 Anti-Freeze Hardening:
//   - heartbeatLoop() is strictly bound to mainLoop()'s monotonic clock step:
//     watchdog.heartbeat is ONLY refreshed when mainLoop stall age < 90s;
//     if mainLoop stalls >= 120s, watchdog logs an alert and exits cleanly so
//     sentinel relaunches a fresh supervisor (ending "brain-dead normal pulse").
//   - dns_takeover.sh remove, runV6Sync, runStatsSample, and runScript all
//     enforce 15s context timeouts with Setpgid + -pgid SIGKILL + WaitDelay.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/alert"
	"hnc.io/dpid/tzlocal"

	"hnc.io/dpid/safeexec"
)

// ─── constants ───────────────────────────────────────────────────────────

const (
	hncDir   = "/data/local/hnc"
	runDir   = hncDir + "/run"
	logDir   = hncDir + "/logs"
	binDir   = hncDir + "/bin"
	dataDir  = hncDir + "/data"
	wdShell  = binDir + "/watchdog.sh"
	wdLog    = logDir + "/watchdog.log"
	stateFil = runDir + "/hnc_state"

	hbFile = runDir + "/watchdog.heartbeat"

	intervalNormal     = 60 * time.Second
	intervalRecovery   = 30 * time.Second
	intervalProbe      = 10 * time.Second // PENDING state probe
	intervalDoze       = 180 * time.Second
	heartbeatTick      = 20 * time.Second // v5.25: 5→20s(接管阈值 120s, 余量足够; 少 540 次写/小时)
	mainLoopHbMaxStale = 90 * time.Second
	mainLoopStallFatal = 120 * time.Second
	auxScriptTimeout   = 15 * time.Second
	logRotateInterval  = 6 * time.Hour
	logMaxBytes        = 1 << 20 // 1 MiB

	// Restart cooldowns
	hotspotdRestartCD = 60 * time.Second
	httpdRestartCD    = 30 * time.Second

	// Restore window throttle (mirror watchdog.sh)
	restoreWindowSec    = 300
	restoreWindowSecMax = 3600
	restoreWindowMax    = 5

	actionTimeout = 30 * time.Second

	engineVersion = "0.6.0"
)

var (
	moduleVersion = "dev"
	versionCode   = "0"
	version       = engineVersion + "-" + moduleVersion
)

func readWatchdogModuleProp(baseDir string) (modVer, verCode string) {
	candidates := []string{
		hncDir + "/module.prop",
		"/data/adb/modules/hotspot_net_ctl/module.prop",
		"/data/adb/modules/hotspot_network_control/module.prop",
	}
	if cleanDir := strings.TrimSpace(baseDir); cleanDir != "" {
		candidates = append([]string{filepath.Join(cleanDir, "module.prop")}, candidates...)
	}
	seen := make(map[string]struct{}, len(candidates))
	for _, p := range candidates {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		b, err := readWDFile(p, 64<<10)
		if err != nil {
			continue
		}
		var fv, fc string
		for _, raw := range strings.Split(string(b), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if v, ok := strings.CutPrefix(line, "version="); ok && fv == "" {
				fv = strings.TrimSpace(v)
			} else if c, ok := strings.CutPrefix(line, "versionCode="); ok && fc == "" {
				fc = strings.TrimSpace(c)
			}
		}
		if fv != "" || fc != "" {
			return fv, fc
		}
	}
	return "", ""
}

func resolveWatchdogVersion(baseDir string) {
	modVer := strings.TrimSpace(moduleVersion)
	verCode := strings.TrimSpace(versionCode)
	if modVer == "" || modVer == "dev" || verCode == "" || verCode == "0" {
		fv, fc := readWatchdogModuleProp(baseDir)
		if (modVer == "" || modVer == "dev") && fv != "" {
			modVer = fv
		}
		if (verCode == "" || verCode == "0") && fc != "" {
			verCode = fc
		}
	}
	if modVer == "" {
		modVer = "dev"
	}
	if verCode == "" {
		verCode = "0"
	}
	if trimmed, ok := strings.CutPrefix(modVer, engineVersion+"-"); ok && trimmed != "" {
		modVer = trimmed
	}
	moduleVersion = modVer
	versionCode = verCode
	version = engineVersion + "-" + modVer
}

func currentWatchdogVersion() string {
	modVer := strings.TrimSpace(moduleVersion)
	if modVer == "" {
		return engineVersion + "-dev"
	}
	if strings.HasPrefix(modVer, engineVersion+"-") {
		return modVer
	}
	return engineVersion + "-" + modVer
}

// ─── globals & monotonic progress vector ────────────────────────────────

var (
	logFile *os.File
	logMu   sync.Mutex

	watchdogCtx, cancelWatchdog = context.WithCancel(context.Background())
	stopCh                      = watchdogCtx.Done()
	pausePath                   = dataDir + "/hnc.paused"

	// v6.0: 单调时钟锚点与 mainLoop 活性绑定(不受 NTP 墙钟跳变影响)
	wdBootEpoch            = time.Now()
	wdMonoNowFn            = wdMonoSinceBootNs
	lastMainLoopStepMonoNs atomic.Int64
	mainLoopSleepEndMonoNs atomic.Int64

	// 单测注入钩子
	wdHeartbeatPath = hbFile
	wdAlertBaseDir  = hncDir
	wdStallExitFn   = os.Exit
)

func init() {
	lastMainLoopStepMonoNs.Store(wdMonoNowFn())
}

// 暂停标记由本机控制脚本先写后停。任何协程一旦看到标记即广播退出，
// 同时取消在途巡检命令，防止清理过程中又拉起服务。恢复必须启动新进程。
func watchdogShouldStop() bool {
	if isWatchdogStopping() {
		return true
	}
	if _, err := os.Lstat(pausePath); !os.IsNotExist(err) {
		cancelWatchdog()
		return true
	}
	if marker := runtimeSwitchPending(); marker != "" {
		logf("runtime switch %s detected, retiring previous watchdog", marker)
		cancelWatchdog()
		return true
	}
	return false
}

func wdMonoSinceBootNs() int64 {
	d := time.Since(wdBootEpoch)
	if d < 0 {
		return 0
	}
	return int64(d)
}

func touchMainLoopStep() {
	lastMainLoopStepMonoNs.Store(wdMonoNowFn())
}

func beginMainLoopSleep(d time.Duration) {
	nowM := wdMonoNowFn()
	lastMainLoopStepMonoNs.Store(nowM)
	if d > 0 {
		mainLoopSleepEndMonoNs.Store(nowM + int64(d) + int64(5*time.Second))
	}
}

func endMainLoopSleep() {
	mainLoopSleepEndMonoNs.Store(0)
	lastMainLoopStepMonoNs.Store(wdMonoNowFn())
}

func currentMainLoopStallAge(nowMono int64) time.Duration {
	if sleepEnd := mainLoopSleepEndMonoNs.Load(); sleepEnd > 0 {
		if nowMono <= sleepEnd {
			return 0
		}
		return time.Duration(nowMono - sleepEnd)
	}
	last := lastMainLoopStepMonoNs.Load()
	if last <= 0 || nowMono <= last {
		return 0
	}
	return time.Duration(nowMono - last)
}

// ─── log + heartbeat ─────────────────────────────────────────────────────

func openLog() {
	_ = os.MkdirAll(logDir, 0o755)
	f, err := openWDLog(wdLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY)
	if err == nil {
		logFile = f
	}
}

func logf(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	line := fmt.Sprintf("[%s] [WDG-GO] %s\n", time.Now().Format("15:04:05"), msg)
	logMu.Lock()
	defer logMu.Unlock()
	if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
}

var wdLogPath = wdLog

// rotateLogIfBig 采用 copytruncate 原地轮转日志(复制副本至 .1 后原地 Truncate(0)),
// 保持原文件 inode 不变, 避免长驻句柄继续写向被重命名的旧 inode。
func rotateLogIfBig() {
	st, err := os.Lstat(wdLogPath)
	if err != nil || !st.Mode().IsRegular() || st.Size() < logMaxBytes {
		return
	}
	logMu.Lock()
	copied := copyLogBackup(wdLogPath, wdLogPath+".1")
	if copied || st.Size() >= 4*logMaxBytes {
		if f, err := openWDLog(wdLogPath, os.O_WRONLY); err == nil {
			if current, err := f.Stat(); err == nil && os.SameFile(st, current) {
				_ = f.Truncate(0)
			}
			_ = f.Close()
		}
		if logFile != nil && wdLogPath == wdLog {
			_ = logFile.Truncate(0)
		}
	}
	logMu.Unlock()
	if copied {
		logf("log rotated via copytruncate (>%d bytes)", logMaxBytes)
	}
}

func copyLogBackup(srcPath, dstPath string) bool {
	src, err := openWDLog(srcPath, os.O_RDONLY)
	if err != nil {
		return false
	}
	defer src.Close()
	dst, err := openWDLog(dstPath, os.O_WRONLY|os.O_CREATE)
	if err != nil {
		return false
	}
	if err := dst.Truncate(0); err != nil {
		_ = dst.Close()
		return false
	}
	if st, err := src.Stat(); err == nil && st.Size() > 4*logMaxBytes {
		if _, err = src.Seek(-4*logMaxBytes, io.SeekEnd); err != nil {
			_ = dst.Close()
			return false
		}
	}
	_, copyErr := io.Copy(dst, io.LimitReader(src, 4*logMaxBytes))
	closeErr := dst.Close()
	return copyErr == nil && closeErr == nil
}

func heartbeatLoop() {
	t := time.NewTicker(heartbeatTick)
	defer t.Stop()
	heartbeatTickOnce()
	for {
		select {
		case <-stopCh:
			return
		case <-t.C:
			heartbeatTickOnce()
		}
	}
}

// heartbeatTickOnce 仅在 mainLoop 单调时钟进度停滞 < 90s 时刷新 watchdog.heartbeat;
// 若 mainLoop 卡死 >= 120s, 记录告警并主动退出交由外层哨兵干净重拉。
func heartbeatTickOnce() bool {
	if watchdogShouldStop() {
		return false
	}
	stall := currentMainLoopStallAge(wdMonoNowFn())
	if stall < mainLoopHbMaxStale {
		if err := publishHeartbeat(); err != nil {
			logf("cannot publish watchdog heartbeat: %v", err)
			return false
		}
		return true
	}
	if stall >= mainLoopStallFatal {
		logf("FATAL: mainLoop stalled for %v (>=%v), recording alert and exiting for clean relaunch",
			stall.Round(time.Second), mainLoopStallFatal)
		acfg := alert.NewConfig(wdAlertBaseDir)
		_ = alert.Append(acfg.AlertsJSONLPath, alert.Alert{
			ID:     alert.MakeAlertID("watchdog_stall", "host", time.Now().Unix()),
			Ts:     time.Now().Unix(),
			Kind:   "watchdog_stall",
			Detail: fmt.Sprintf("hnc_watchdog 主循环卡死 %v, 已主动退出由哨兵重拉恢复", stall.Round(time.Second)),
		})
		// Keep the lease until process exit. Dropping it while the main loop
		// is still executing would let another writer start prematurely.
		wdStallExitFn(1)
		return false
	}
	logf("WARN: mainLoop step stale (%v >= %v), withholding watchdog.heartbeat",
		stall.Round(time.Second), mainLoopHbMaxStale)
	return false
}

func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil && !isZombie(pid)
}

func isShellInterpreterBase(base string) bool {
	switch base {
	case "sh", "mksh", "ash", "dash", "bash", "busybox", "toybox":
		return true
	default:
		return false
	}
}

// daemonPidAlive 在 processAlive 基础上校验 wdProcRoot/<pid>/cmdline(回退 comm)匹配预期守护进程名,
// 严防外部 pidfile 的数字 PID 回绕复用导致漏拉守护进程或 root 误杀系统进程。
func daemonPidAlive(pid int, expectedNames ...string) bool {
	if pid <= 0 || (pid == 1 && os.Getpid() != 1) || len(expectedNames) == 0 {
		return false
	}
	if !processAlive(pid) {
		return false
	}
	pidStr := strconv.Itoa(pid)
	if raw, err := os.ReadFile(filepath.Join(wdProcRoot, pidStr, "cmdline")); err == nil {
		if len(bytes.TrimRight(raw, "\x00 \t\r\n")) > 0 {
			parts := bytes.Split(raw, []byte{0})
			arg0 := strings.TrimSpace(string(parts[0]))
			base0 := filepath.Base(arg0)
			for _, exp := range expectedNames {
				if exp != "" && (arg0 == exp || base0 == exp) {
					return true
				}
			}
			if isShellInterpreterBase(base0) && len(parts) > 1 {
				arg1 := strings.TrimSpace(string(parts[1]))
				if arg1 != "" && arg1 != "-c" {
					base1 := filepath.Base(arg1)
					for _, exp := range expectedNames {
						if exp != "" && (arg1 == exp || base1 == exp) {
							return true
						}
					}
				}
			}
			return false
		}
	}
	if raw, err := os.ReadFile(filepath.Join(wdProcRoot, pidStr, "comm")); err == nil {
		comm := strings.TrimSpace(string(raw))
		if comm != "" {
			for _, exp := range expectedNames {
				if exp == "" {
					continue
				}
				trunc := exp
				if len(trunc) > 15 {
					trunc = trunc[:15]
				}
				if comm == exp || comm == trunc {
					return true
				}
			}
		}
	}
	return false
}

// isZombie 进程已退出、只是还没被回收(/proc/<pid>/stat 状态 Z)。
func isZombie(pid int) bool {
	b, err := os.ReadFile(filepath.Join(wdProcRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	s := string(b)
	if i := strings.LastIndexByte(s, ')'); i >= 0 && i+2 < len(s) {
		return s[i+2] == 'Z'
	}
	return false
}

// ─── action invocation (sh watchdog.sh action <name> [args...]) ─────────

type actionResult struct {
	exitCode int
	stdout   string
	err      error
}

// shellPath returns the shell interpreter to run business-logic scripts with.
// Never use a shell from inherited PATH.
func shellPath() string {
	for _, path := range []string{"/system/bin/sh", binDir + "/sh", "/bin/sh", "/usr/bin/sh"} {
		stat := os.Stat
		if path == binDir+"/sh" {
			stat = os.Lstat
		}
		if st, err := stat(path); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			return path
		}
	}
	return "/system/bin/sh"
}

// runAction forks watchdog.sh with the action subcommand. Returns the
// subcommand's exit code, captured stdout, and any spawn-level error.
func runAction(name string, args ...string) actionResult {
	if watchdogShouldStop() {
		return actionResult{exitCode: -1, err: context.Canceled}
	}
	start := nowFn() // v5.28 A2: 耗时统计
	ctx, cancel := context.WithTimeout(watchdogCtx, watchdogActionTimeout(name))
	defer cancel()
	touchMainLoopStep()
	res := invokeAction(ctx, hncDir, wdShell, name, args...)
	touchMainLoopStep()
	runStatsFn(name, res.exitCode, res.err, nowFn().Sub(start).Seconds()*1000, nowFn())
	if res.err == nil && (res.exitCode == 0 || res.exitCode == 8) && (name == "full_restore" || name == "restore_rules") {
		wakeAppLimitLoop()
	}
	return res
}

// runBoundedShellScript 以独立进程组 + 硬超时(15s)执行辅助脚本, 超时瞬间连根 SIGKILL 整个进程组。
func runBoundedShellScript(timeout time.Duration, scriptPath string, args ...string) error {
	if watchdogShouldStop() {
		return context.Canceled
	}
	if timeout <= 0 {
		timeout = auxScriptTimeout
	}
	ctx, cancel := context.WithTimeout(watchdogCtx, timeout)
	defer cancel()

	cmdArgs := append([]string{scriptPath}, args...)
	cmd := exec.CommandContext(ctx, shellPath(), cmdArgs...)
	cmd.Env = os.Environ()
	// nil = /dev/null, 避免创建管道导致后台孙进程阻塞 Wait
	cmd.Stdout, cmd.Stderr = nil, nil
	safeexec.Harden(cmd, 2*time.Second)
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		logf("WARN: script %s timed out after %v (killed process group)", filepath.Base(scriptPath), timeout)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%s: %w", filepath.Base(scriptPath), ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(scriptPath), err)
	}
	return nil
}

// ─── state machine ──────────────────────────────────────────────────────

type stateKind int

const (
	statePending stateKind = iota
	stateActive
	stateUnavailable
)

type wdState struct {
	kind  stateKind
	iface string
}

func readState() wdState {
	data, err := readWDFile(filepath.Join(natRunDir, "hnc_state"), 128)
	if os.IsNotExist(err) {
		return wdState{kind: statePending}
	}
	if err != nil {
		return wdState{kind: stateUnavailable}
	}
	raw := strings.TrimSuffix(string(data), "\n")
	if raw == "PENDING" {
		return wdState{kind: statePending}
	}
	if iface, ok := strings.CutPrefix(raw, "ACTIVE:"); ok && validWDInterface(iface) {
		return wdState{kind: stateActive, iface: iface}
	}
	return wdState{kind: stateUnavailable}
}

// watchdog.sh owns ACTIVE transitions inside its restore lock. The Go
// supervisor publishes only PENDING before retiring the former interface.
func writeState(s wdState) {
	if s.kind != statePending {
		return
	}
	path := filepath.Join(natRunDir, "hnc_state")
	if err := checkRuntimeTarget(path); err != nil {
		logf("state: %v", err)
		return
	}
	if err := wdWriteAtomic(path, []byte("PENDING"), 0600); err != nil {
		logf("state: %v", err)
	}
}

// ─── daemon process management ──────────────────────────────────────────

type daemonSpec struct {
	name     string
	binPath  string
	args     []string
	logFile  string
	pidFile  string
	cooldown time.Duration
}

func httpdDaemon() daemonSpec {
	return daemonSpec{
		name:     "hnc_httpd",
		binPath:  hncDir + "/daemon/hnc_httpd/hnc_httpd",
		args:     []string{"-hnc-dir", hncDir},
		logFile:  logDir + "/httpd.log",
		pidFile:  runDir + "/httpd.pid",
		cooldown: httpdRestartCD,
	}
}

func hotspotdDaemon() daemonSpec {
	args := []string{"-d"}
	return daemonSpec{
		name:     "hotspotd",
		binPath:  binDir + "/hotspotd",
		args:     args,
		logFile:  logDir + "/hotspotd.log",
		pidFile:  runDir + "/hotspotd.pid",
		cooldown: hotspotdRestartCD,
	}
}

// ── dpid 守护者 = run/dpid_launcher.choice(v5.26 T2 起唯一权威) ──────────────

func parseLauncherChoice(raw string) string {
	c := strings.TrimSpace(raw)
	switch c {
	case "launcher", "direct":
		return c
	default:
		return ""
	}
}

func readLauncherChoiceAt(path string) string {
	b, err := readWDFile(path, 128)
	if err != nil {
		return ""
	}
	return parseLauncherChoice(string(b))
}

func readLauncherChoice() string {
	return readLauncherChoiceAt(m5RunDir + "/dpid_launcher.choice") // m5RunDir 默认 = runDir
}

func superviseDpid() {
	if watchdogShouldStop() {
		return
	}
	superviseDpidM5(readLauncherChoice(), nowFn())
}

const alertScanEvery = 5 * time.Minute

var (
	lastRestartMu sync.Mutex
	lastRestart   = map[string]time.Time{}
)

func cooldownOK(name string, cd time.Duration) bool {
	lastRestartMu.Lock()
	defer lastRestartMu.Unlock()
	last := lastRestart[name]
	if !last.IsZero() && time.Since(last) < cd {
		return false
	}
	lastRestart[name] = time.Now()
	return true
}

const (
	httpdHealthURL              = "http://127.0.0.1:8444/api/health"
	httpdHealthProbeTimeout     = 2 * time.Second
	httpdStartupGrace           = 15 * time.Second
	httpdFreezeTimeoutThreshold = 2
)

var (
	wdProcRoot              = "/proc"
	wdCgroupV2Root          = "/sys/fs/cgroup"
	wdDevFreezerRoot        = "/dev/freezer"
	protectDaemonProcessFn  = protectDaemonProcess
	dnsTakeoverRemoveFn     = runDNSTakeoverRemove
	terminateFrozenDaemonFn = terminateFrozenDaemon
	spawnDaemonFn           = spawnDaemon
	httpdStateFn            = readState
	httpdHealthProbeEnabled bool
	httpdHealthProbeFn      = probeHttpdHealth
	httpdLastSpawnAt        time.Time
	httpdUnresponsiveStreak int

	protectedPIDsMu sync.Mutex
	protectedPIDs   = map[int]struct{}{}
)

// protectDaemonProcess 尽力将守护进程 PID 迁出国产 ROM 的 App cgroup 冻结组,
// 并设置 oom_score_adj=-900 降低 LMK 误杀概率。
func protectDaemonProcess(pid int) {
	if pid <= 0 {
		return
	}
	pidStr := strconv.Itoa(pid)
	_ = os.WriteFile(filepath.Join(wdCgroupV2Root, "cgroup.procs"), []byte(pidStr), 0o644)
	_ = os.WriteFile(filepath.Join(wdDevFreezerRoot, "cgroup.procs"), []byte(pidStr), 0o644)
	_ = os.WriteFile(filepath.Join(wdCgroupV2Root, "freezer", "cgroup.procs"), []byte(pidStr), 0o644)
	_ = os.WriteFile(filepath.Join(wdProcRoot, pidStr, "oom_score_adj"), []byte("-900\n"), 0o644)
}

func hardenSelfProcess() {
	_ = os.WriteFile(filepath.Join(wdProcRoot, "self", "oom_score_adj"), []byte("-900\n"), 0o644)
	protectDaemonProcessFn(os.Getpid())
}

func ensureDaemonProtectedOnce(pid int) {
	if pid <= 0 {
		return
	}
	protectedPIDsMu.Lock()
	_, seen := protectedPIDs[pid]
	if !seen {
		if len(protectedPIDs) > 64 {
			protectedPIDs = map[int]struct{}{}
		}
		protectedPIDs[pid] = struct{}{}
	}
	protectedPIDsMu.Unlock()
	if !seen {
		protectDaemonProcessFn(pid)
	}
}

func forgetProtectedPID(pid int) {
	protectedPIDsMu.Lock()
	delete(protectedPIDs, pid)
	protectedPIDsMu.Unlock()
}

// isProcessCgroupFrozen 读取 /proc/<pid>/cgroup 检查进程是否被 ROM 置入 cgroup.freeze=1 或 FROZEN 墓碑态。
func isProcessCgroupFrozen(pid int) bool {
	if pid <= 0 {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(wdProcRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return false
	}
	for _, ln := range strings.Split(string(raw), "\n") {
		parts := strings.SplitN(strings.TrimSpace(ln), ":", 3)
		if len(parts) != 3 {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimSpace(parts[2]), "/")
		if rel == "" || rel == "." || strings.Contains(rel, "..") {
			continue
		}
		if parts[0] == "0" {
			if b, err := os.ReadFile(filepath.Join(wdCgroupV2Root, rel, "cgroup.freeze")); err == nil {
				if strings.TrimSpace(string(b)) == "1" {
					return true
				}
			}
			if b, err := os.ReadFile(filepath.Join(wdCgroupV2Root, rel, "cgroup.events")); err == nil {
				for _, ev := range strings.Split(string(b), "\n") {
					if strings.TrimSpace(ev) == "frozen 1" {
						return true
					}
				}
			}
		}
		if strings.Contains(parts[1], "freezer") {
			for _, base := range []string{wdDevFreezerRoot, filepath.Join(wdCgroupV2Root, "freezer")} {
				if b, err := os.ReadFile(filepath.Join(base, rel, "freezer.state")); err == nil {
					st := strings.TrimSpace(string(b))
					if st == "FROZEN" || st == "FREEZING" {
						return true
					}
				}
			}
		}
	}
	return false
}

func probeHttpdHealth() bool {
	client := &http.Client{
		Timeout:   httpdHealthProbeTimeout,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	resp, err := client.Get(httpdHealthURL)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	return resp.StatusCode >= 200 && resp.StatusCode < 500
}

func checkHttpdFrozen(pid int) (bool, string) {
	if isProcessCgroupFrozen(pid) {
		return true, "cgroup_frozen"
	}
	if httpdHealthProbeEnabled && httpdStateFn().kind == stateActive {
		now := nowFn()
		if !httpdLastSpawnAt.IsZero() && now.Sub(httpdLastSpawnAt) >= 0 && now.Sub(httpdLastSpawnAt) < httpdStartupGrace {
			return false, ""
		}
		if httpdHealthProbeFn() {
			httpdUnresponsiveStreak = 0
			return false, ""
		}
		httpdUnresponsiveStreak++
		if httpdUnresponsiveStreak >= httpdFreezeTimeoutThreshold {
			return true, fmt.Sprintf("health_timeout_streak=%d", httpdUnresponsiveStreak)
		}
		return false, ""
	}
	httpdUnresponsiveStreak = 0
	return false, ""
}

func terminateFrozenDaemon(pid int) {
	if !daemonPidAlive(pid, "hnc_httpd") {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	time.Sleep(200 * time.Millisecond)
	if daemonPidAlive(pid, "hnc_httpd") {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		time.Sleep(100 * time.Millisecond)
	}
}

func runDNSTakeoverRemove() {
	ctx, cancel := context.WithTimeout(watchdogCtx, auxScriptTimeout)
	defer cancel()
	if err := removeDNSTakeover(ctx, hncDir); err != nil && !errors.Is(err, context.Canceled) {
		logf("WARN: DNS cleanup unverified before httpd restart: %v", err)
	}
}

// 只保留足以核对 DNSTK=off 的有限输出，异常脚本写入再多内容也不会扩容。
type dnsRemovalAck struct {
	buf [64]byte
	n   int
}

func (a *dnsRemovalAck) Write(p []byte) (int, error) {
	a.n += copy(a.buf[a.n:], p)
	return len(p), nil
}

// 与 HTTPD 的关闭清理可能短暂争用同一把锁。共用一次超时预算做一次补撤，
// 不因为权限故障永久阻止 HTTPD 重启，由新进程首轮核对继续恢复。
func removeDNSTakeover(ctx context.Context, dir string) error {
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cmd := exec.CommandContext(ctx, shellPath(), dir+"/bin/dns_takeover.sh", "remove")
		cmd.Env = append(os.Environ(), "HNC_DIR="+dir, "HNC="+dir)
		var ack dnsRemovalAck
		cmd.Stdout = &ack
		safeexec.Harden(cmd, 2*time.Second)
		err = cmd.Run()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			if ack.n < len(ack.buf) && strings.TrimSpace(string(ack.buf[:ack.n])) == "DNSTK=off" {
				return nil
			}
			err = errors.New("missing DNS cleanup acknowledgement")
		}
	}
	return err
}

// ensureDaemonRunning checks the daemon's pidfile, repairs it if a live
// process matches, detects frozen/unresponsive hnc_httpd to prevent DNS blackholes,
// otherwise (re)launches under cooldown.
func ensureDaemonRunning(d daemonSpec) {
	if watchdogShouldStop() {
		return
	}
	launcher := d.binPath
	launcherArgs := d.args
	watchPidFile := d.pidFile
	expectedName := filepath.Base(launcher)
	alivePid := 0

	// Is the watched pidfile alive? (Prefer kernel pidfd handle when spawned by us)
	if data, err := readWDFile(watchPidFile, 32); err == nil {
		if pid, _ := strconv.Atoi(strings.TrimSpace(string(data))); pid > 0 {
			if proc := lookupSpawnedProcess(watchPidFile, pid); proc != nil {
				if alive, supported := pidfdProcessAlive(proc); supported {
					if alive {
						alivePid = pid
					} else {
						untrackSpawnedProcess(watchPidFile, proc)
					}
				} else if daemonPidAlive(pid, d.name, expectedName) {
					alivePid = pid
				} else {
					untrackSpawnedProcess(watchPidFile, proc)
				}
			} else if daemonPidAlive(pid, d.name, expectedName) {
				alivePid = pid
			}
		}
	}
	if alivePid <= 0 {
		if live := findLiveByName(expectedName); live > 0 {
			alivePid = live
			if err := publishWDNumber(watchPidFile, int64(live)); err != nil {
				logf("%s: cannot repair pidfile: %v", d.name, err)
				return
			}
			logf("%s: live without pidfile, repaired (pid=%d)", d.name, live)
		}
	}

	dnsRemoved := false
	if alivePid > 0 {
		ensureDaemonProtectedOnce(alivePid)
		if d.name != "hnc_httpd" {
			return
		}
		frozen, reason := checkHttpdFrozen(alivePid)
		if !frozen || watchdogShouldStop() {
			return
		}
		logf("WARN: hnc_httpd pid=%d frozen/unresponsive (%s); removing dns_takeover before restart", alivePid, reason)
		// 先跑 ./bin/dns_takeover.sh remove 解除 DNS 劫持保热点不断网, 再解冻并重拉 hnc_httpd
		dnsTakeoverRemoveFn()
		dnsRemoved = true
		if daemonPidAlive(alivePid, d.name, expectedName) {
			protectDaemonProcessFn(alivePid)
			terminateFrozenDaemonFn(alivePid)
		} else {
			logf("WARN: %s pid=%d identity changed before terminate; skipping kill", d.name, alivePid)
		}
		if proc := lookupSpawnedProcess(watchPidFile, alivePid); proc != nil {
			untrackSpawnedProcess(watchPidFile, proc)
		}
		forgetProtectedPID(alivePid)
		clearOwnedPID(watchPidFile, alivePid)
		httpdUnresponsiveStreak = 0
	}

	if _, err := os.Stat(launcher); err != nil {
		return
	}
	if !cooldownOK(d.name, d.cooldown) {
		return
	}

	if d.name == "hnc_httpd" && !dnsRemoved {
		dnsTakeoverRemoveFn()
	}

	if watchdogShouldStop() {
		return
	}
	logf("%s: process gone, launching %s", d.name, launcher)
	if err := spawnDaemonFn(launcher, launcherArgs, d.logFile, watchPidFile); err != nil {
		logf("%s: launch failed: %v", d.name, err)
	}
}

func spawnDaemon(bin string, args []string, logPath, pidFile string) error {
	if watchdogShouldStop() {
		return context.Canceled
	}
	if err := checkRuntimeTarget(pidFile); err != nil {
		return err
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = os.Environ()
	if out, err := openWDLog(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY); err == nil {
		defer out.Close()
		cmd.Stdout, cmd.Stderr = out, out
	} else {
		// A nil output points to /dev/null; io.Discard creates a pipe that
		// can keep Wait blocked after the launcher exits.
		logf("daemon log %s unavailable: %v", filepath.Base(logPath), err)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := withRuntimeLaunchGuard(func() error {
		if !m5LaunchAllowed(filepath.Base(bin), filepath.Dir(pidFile)) {
			return fmt.Errorf("daemon lease busy or unavailable: %s", filepath.Base(bin))
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		if workerOwnsPID(bin, pidFile) {
			return nil
		}
		if err := publishWDNumber(pidFile, int64(cmd.Process.Pid)); err != nil {
			_ = safeexec.KillGroup(cmd)
			_ = cmd.Wait()
			return fmt.Errorf("publish daemon pid: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	ensureDaemonProtectedOnce(cmd.Process.Pid)
	if filepath.Base(bin) == "hnc_httpd" {
		httpdLastSpawnAt = nowFn()
		httpdUnresponsiveStreak = 0
	}
	trackSpawnedProcess(pidFile, cmd.Process)
	go reapDaemon(cmd, pidFile)
	return nil
}

// findLiveByName scans wdProcRoot for a process whose comm or exe basename matches.
func findLiveByName(name string) int {
	entries, err := os.ReadDir(wdProcRoot)
	if err != nil {
		return 0
	}
	mypid := os.Getpid()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == mypid {
			continue
		}
		if data, err := os.ReadFile(filepath.Join(wdProcRoot, e.Name(), "comm")); err == nil {
			if strings.TrimSpace(string(data)) == name && !isZombie(pid) {
				return pid
			}
		}
		if data, err := os.ReadFile(filepath.Join(wdProcRoot, e.Name(), "cmdline")); err == nil {
			argv0 := strings.SplitN(string(data), "\x00", 2)[0]
			if filepath.Base(argv0) == name && !isZombie(pid) {
				return pid
			}
		}
	}
	return 0
}

// ─── doze detection ─────────────────────────────────────────────────────

const (
	dozeBatteryCapPath = "/sys/class/power_supply/battery/capacity"
	dozeLowBatteryPct  = 5
)

var (
	dozeCacheMu      sync.Mutex
	dozeCached       bool
	dozeCheckTS      time.Time
	batteryCapPathFn = func() string { return dozeBatteryCapPath }
)

// readBatteryCapacity 纯 Go 0-fork 读 /sys/class/power_supply/battery/capacity。
// 读不到或非合法 0..100 数值返回 (-1, false)。
func readBatteryCapacity() (int, bool) {
	b, err := os.ReadFile(batteryCapPathFn())
	if err != nil {
		return -1, false
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || v < 0 || v > 100 {
		return -1, false
	}
	return v, true
}

// isDoze 纯 Go 0-fork 低功耗判定:
//   - 不再 fork `./bin/watchdog.sh action is_doze` 唤醒 system_server;
//   - 复用 run/activity.json 的熄屏静默态 (s.OK && s.Quiet → 直接降频);
//   - 保留电量 <5% 低电降频 (读 /sys/class/power_supply/battery/capacity, 30s 缓存)。
func isDoze() bool {
	s := actSnapshotFn()
	if s.OK && s.Quiet {
		return true
	}
	dozeCacheMu.Lock()
	defer dozeCacheMu.Unlock()
	now := nowFn()
	if !dozeCheckTS.IsZero() {
		if el := now.Sub(dozeCheckTS); el >= 0 && el < 30*time.Second {
			return dozeCached
		}
	}
	lowBat := false
	if capPct, ok := readBatteryCapacity(); ok && capPct < dozeLowBatteryPct {
		lowBat = true
	}
	dozeCached = lowBat
	dozeCheckTS = now
	return dozeCached
}

// ─── restore window throttle ────────────────────────────────────────────

type restoreThrottle struct {
	windowStart     time.Time
	windowCount     int
	consecutive     int
	passiveMode     bool
	passiveExitTS   time.Time
	totalRestores   int
	passiveLogged   bool
	activeIface     string
	activeIfIndex   int
	exemptedIfIndex int
	refreshAt       time.Time
	refreshDelay    time.Duration
	activation      activationRetry
	cleanupAfter    time.Time
}

func (r *restoreThrottle) resetActiveIface() {
	r.refreshDelay = 0
	r.refreshAt = time.Time{}
	r.activeIface = ""
	r.activeIfIndex = 0
	r.exemptedIfIndex = 0
}

func (r *restoreThrottle) recordHealthyIface(iface string, ifindex int) {
	if r.activeIface != "" && r.activeIface != iface {
		r.activeIfIndex = 0
		r.exemptedIfIndex = 0
	}
	r.activeIface = iface
	if ifindex > 0 {
		r.activeIfIndex = ifindex
		r.exemptedIfIndex = 0
	}
}

// tryExemptBandSwitch 仅当同热点口名下实测正整数 ifindex 相比上一轮健康值发生真实跳变
// (每次新 ifindex 仅豁免一次)时返回 (prevIfIndex, true), 将重建视为正常切频段而不计入熔断窗口。
func (r *restoreThrottle) tryExemptBandSwitch(iface string, curIfIndex int) (int, bool) {
	if iface == "" || r.activeIface != iface || r.activeIfIndex <= 0 || curIfIndex <= 0 {
		return 0, false
	}
	if curIfIndex == r.activeIfIndex || curIfIndex == r.exemptedIfIndex {
		return 0, false
	}
	prev := r.activeIfIndex
	r.exemptedIfIndex = curIfIndex
	return prev, true
}

func readPositiveIfIndex(iface string) int {
	if iface == "" || sysIfIndexFn == nil {
		return 0
	}
	s, err := sysIfIndexFn(iface)
	if err != nil {
		return 0
	}
	idx, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || idx <= 0 {
		return 0
	}
	return idx
}

func (r *restoreThrottle) currentWindowDur() time.Duration {
	dur := time.Duration(restoreWindowSec) * time.Second
	for i := 0; i < r.consecutive && dur < time.Duration(restoreWindowSecMax)*time.Second; i++ {
		dur *= 2
	}
	if dur > time.Duration(restoreWindowSecMax)*time.Second {
		dur = time.Duration(restoreWindowSecMax) * time.Second
	}
	return dur
}

func (r *restoreThrottle) refreshWindow(now time.Time) {
	if r.windowStart.IsZero() || now.Sub(r.windowStart) >= r.currentWindowDur() {
		r.windowStart = now
		r.windowCount = 0
		if r.passiveMode {
			if now.Sub(r.passiveExitTS) < time.Duration(restoreWindowSec*2)*time.Second {
				r.consecutive++
				logf("exiting passive but re-triggering soon (consec=%d)", r.consecutive)
			} else {
				r.consecutive = 0
			}
			logf("exiting passive mode")
			r.passiveMode = false
			r.passiveLogged = false
			r.passiveExitTS = now
			clearPassiveMarker(natRunDir)
		}
	}
}

func (r *restoreThrottle) onHealthFail() bool {
	r.refreshWindow(nowFn())
	if r.passiveMode {
		if !r.passiveLogged {
			logf("health_fail in passive mode, skipping restore")
			r.passiveLogged = true
		}
		return false
	}
	r.windowCount++
	r.totalRestores++
	return true
}

func (r *restoreThrottle) onRestoreDone() {
	if r.windowCount >= restoreWindowMax {
		logf("RESTORE window limit hit, entering passive mode")
		r.passiveMode = true
		if err := wdWriteAtomic(filepath.Join(natRunDir, "watchdog_passive.marker"), nil, 0644); err != nil {
			logf("passive marker: %v", err)
		}
	}
}

// ─── signal handling ────────────────────────────────────────────────────

func handleSignals() func() {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case sig := <-ch:
			cancelWatchdog()
			logf("received signal %v, shutting down", sig)
		case <-done:
			return
		}
		select {
		case <-ch:
			os.Exit(2)
		case <-done:
		}
	}()
	return func() { signal.Stop(ch); close(done); <-stopped }
}

// ─── main loop ──────────────────────────────────────────────────────────

func mainLoop() {
	httpdHealthProbeEnabled = true
	ls := newLoopState()
	touchMainLoopStep()

	for !watchdogShouldStop() {
		if !ls.firstRound {
			touchMainLoopStep()
			interval := ls.currentInterval
			if isDozeFn() {
				interval = intervalDoze
			}
			// The first lease refresh has a specific deadline even when the
			// last activity sample still describes a sleeping, offline AP.
			if d := ls.throttle.refreshAt.Sub(nowFn()); d > 0 && d < interval {
				interval = d
			}
			if d := hsSched.maxSleep(nowFn()); d >= 0 && d < interval {
				interval = d
			}
			beginMainLoopSleep(interval)
			ok, _ := sleepOrWake(interval)
			endMainLoopSleep()
			if !ok || watchdogShouldStop() {
				return
			}
		}
		ls.firstRound = false
		touchMainLoopStep()

		ls.tick(readState())
		if watchdogShouldStop() {
			return
		}
		touchMainLoopStep()

		// Daemon supervision (regardless of state)
		ensureDaemonRunning(hotspotdDaemon())
		touchMainLoopStep()
		ensureDaemonRunning(httpdDaemon())
		touchMainLoopStep()
		superviseDpid()
		touchMainLoopStep()
	}
}

const cleanupRulesSuppressSec = 600

// cleanupRulesMarkerActive 检查 run/cleanup_rules.marker 是否处于 600s 规则恢复抑制窗口内。
// 若 marker 已过期(>=600s)或内容非法/未来越界, 自动清理过期文件并返回 false。
func cleanupRulesMarkerActive(runPath string, now time.Time) bool {
	if runPath == "" {
		return false
	}
	markerPath := filepath.Join(runPath, "cleanup_rules.marker")
	b, err := readWDFile(markerPath, 96)
	if err != nil {
		// 不能读取已存在的抑制标记时，不自动恢复被用户手动停止的规则。
		return !os.IsNotExist(err)
	}
	mts, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err == nil && mts > 0 {
		age := now.Unix() - mts
		if age >= -5 && age < cleanupRulesSuppressSec {
			return true
		}
	}
	_ = os.Remove(markerPath)
	return false
}

func handlePending(throttle *restoreThrottle) time.Duration {
	if !finishRetirement(throttle) {
		return intervalRecovery
	}
	m4Writer.hotspotDown()
	if throttle != nil {
		throttle.resetActiveIface()
	}
	touchMainLoopStep()
	res := probeHotspotFn()
	touchMainLoopStep()
	if res.err != nil || res.exitCode != 0 || res.stdout == "" {
		if throttle != nil && res.err == nil && res.exitCode == 1 {
			throttle.activation = activationRetry{}
		}
		return intervalProbe
	}
	parts := strings.Fields(res.stdout)
	if len(parts) != 2 {
		return intervalProbe
	}
	return throttle.activate("", parts[0], parts[1])
}

func handleActive(activeIface string, throttle *restoreThrottle, aux *activeAux) time.Duration {
	touchMainLoopStep()
	probe := probeHotspotFn()
	touchMainLoopStep()
	if probe.err != nil || (probe.exitCode != 0 && probe.exitCode != 1) || (probe.exitCode == 0 && probe.stdout == "") {
		// 探测命令暂不可用，不能把读权限错误当作用户主动关闭热点。
		return intervalRecovery
	}
	if probe.exitCode == 1 {
		logf("STATE ACTIVE:%s -> PENDING (hotspot closed)", activeIface)
		if throttle != nil {
			throttle.resetActiveIface()
		}
		m4Writer.hotspotDown()
		onlineAcc.hotspotDown(nowFn())
		if err := recordRetiringIface(activeIface); err != nil {
			logf("retire_iface: cannot persist %s: %v", activeIface, err)
			return intervalRecovery
		}
		writeStateFn(wdState{kind: statePending})
		if readState().kind != statePending {
			return intervalRecovery
		}
		// 关热点后立即处理上一次的 offload 压制，避免等满整轮待机间隔。
		wakeOffloadPlan()
		if !finishRetirement(throttle) {
			return intervalRecovery
		}
		return intervalProbe
	}
	parts := strings.Fields(probe.stdout)
	if len(parts) != 2 || !validWDInterface(parts[0]) {
		return intervalRecovery
	}
	newIface, newIP := parts[0], parts[1]

	if newIface != activeIface {
		// Do not keep attributing traffic to the previous AP during retries.
		m4Writer.hotspotDown()
		if throttle != nil {
			throttle.resetActiveIface()
		}
		return throttle.activate(activeIface, newIface, newIP)
	}
	if throttle != nil {
		throttle.activation = activationRetry{}
	}
	if throttle != nil && throttle.activeIface != "" && throttle.activeIface != newIface {
		throttle.resetActiveIface()
	}

	now := nowFn()
	onlineAcc.sample(now)
	m4Writer.tick(newIface, now)
	// If sysfs is temporarily hidden, allow passive discovery to continue
	// but do not trigger writes without an interface-generation token.
	idx := readPositiveIfIndex(newIface)
	if idx <= 0 {
		return intervalRecovery
	}
	// Refresh an evicted snapshot without defeating failure backoff.
	proof, valid := activeCapabilities(natRunDir, newIface, idx, now)
	if aux.cap.due(newIface, now) || !valid && aux.cap.retry == 0 {
		res := runActionFn("capability_probe", newIface)
		touchMainLoopStep()
		if readPositiveIfIndex(newIface) != idx {
			return intervalRecovery
		}
		now = nowFn()
		proof, valid = activeCapabilities(natRunDir, newIface, idx, now)
		if res.exitCode != 0 || res.err != nil || !valid {
			aux.cap.failed(newIface, now)
		} else {
			// A previously unsupported uplink may now be usable, even on
			// the same generation. Check it in this round.
			aux.lastUplink = time.Time{}
			aux.cap.mark(newIface, proof.when)
		}
	}

	healthRC := checkHealthFn(newIface)
	touchMainLoopStep()
	if readPositiveIfIndex(newIface) != idx {
		return intervalRecovery
	}
	job := pendingForGeneration(newIface, idx)
	if job.core() && (healthRC == natHealthOK || healthRC == natHealthDeviceClassLost) {
		healthRC = natHealthLost
	}
	switch healthRC {
	case natHealthOK:
		aux.pending.resume(job)
		if job.stage != "" && readPositiveIfIndex(newIface) != idx {
			return intervalRecovery
		}
		if throttle.refreshDue(newIface, idx, nowFn()) {
			res := runActionFn("restore_rules", newIface, strconv.Itoa(idx))
			touchMainLoopStep()
			if readPositiveIfIndex(newIface) != idx {
				return intervalRecovery
			}
			if res.err != nil || res.exitCode != 0 && res.exitCode != 8 {
				throttle.deferRefresh(newIface, idx)
				return intervalRecovery
			}
			throttle.refreshDelay = 0
		}
		if throttle != nil {
			throttle.recordHealthyIface(newIface, idx)
		}
		recovering := aux.recoveryRounds > 0
		if aux.recoveryRounds > 0 {
			aux.recoveryRounds--
		}
		now := nowFn()
		if now.Sub(aux.lastV6Sync) >= 60*time.Second {
			runV6SyncFn()
			touchMainLoopStep()
			aux.lastV6Sync = now
		}
		if statsSampleDue(aux.lastStatsSample, now) {
			runStatsSampleFn()
			touchMainLoopStep()
			aux.lastStatsSample = now
		}
		if recovering || now.Sub(aux.lastUplink) >= tcUplinkEvery {
			// 已知不支持 IFB 时只保留能力重探测，不每三分钟空跑 shell。
			if (!valid || proof.uplink) && !uplinkCooling(newIface, now) {
				if ok, unknown := nativeUplinkOK(newIface); !ok || unknown {
					touchMainLoopStep()
					_ = runActionFn("tc_uplink_healthy", newIface, strconv.Itoa(idx))
				}
			}
			touchMainLoopStep()
			aux.lastUplink = now
		}
		if throttle != nil && now.Before(throttle.refreshAt) {
			return throttle.refreshAt.Sub(now)
		}
		return intervalNormal

	case natHealthBusy, natHealthUnknown:
		return intervalNormal

	default:
		if cleanupRulesMarkerActive(natRunDir, nowFn()) {
			return intervalNormal
		}
		curIdx := readPositiveIfIndex(newIface)
		if curIdx != idx {
			return intervalRecovery
		}
		if throttle == nil {
			throttle = &restoreThrottle{}
		}
		throttle.refreshAt = time.Time{}
		if prevIdx, exempt := throttle.tryExemptBandSwitch(newIface, curIdx); exempt {
			logf("iface %s ifindex jumped %d -> %d (band switch), restoring without throttle penalty",
				newIface, prevIdx, curIdx)
			res := runActionFn("full_restore",
				fmt.Sprintf("band_switch_ifindex (%s %d->%d)", newIface, prevIdx, curIdx), newIface, strconv.Itoa(curIdx))
			touchMainLoopStep()
			if res.exitCode != 0 {
				logf("full_restore (band switch) rc=%d", res.exitCode)
			}
			aux.recoveryRounds = 3
			return intervalRecovery
		}
		if !throttle.onHealthFail() {
			return intervalNormal
		}
		action, arg := "full_restore", fmt.Sprintf("health_fail (total=%d, window=%d/%d)",
			throttle.totalRestores, throttle.windowCount, restoreWindowMax)
		if healthRC == natHealthDeviceClassLost {
			action, arg = "restore_rules", newIface
		}
		args := []string{arg}
		if action == "full_restore" {
			args = append(args, newIface)
		}
		res := runActionFn(action, append(args, strconv.Itoa(curIdx))...)
		touchMainLoopStep()
		if res.exitCode != 0 {
			logf("%s rc=%d", action, res.exitCode)
		}
		throttle.onRestoreDone()
		aux.recoveryRounds = 3
		return intervalRecovery
	}
}

// runV6Sync forks bin/v6_sync.sh with 15s hard timeout & process-group isolation.
func runV6Sync() {
	runBoundedShellScript(auxScriptTimeout, binDir+"/v6_sync.sh", "sync")
}

// runScript 执行一个 bin/ 下的脚本(stdout/stderr 丢弃, 独立进程组 + 15s 硬超时)。
func runScript(path string, args ...string) {
	runBoundedShellScript(auxScriptTimeout, path, args...)
}

// runStatsSample forks bin/stats_sample.sh with 15s hard timeout & process-group isolation.
func runStatsSample() {
	runBoundedShellScript(auxScriptTimeout, binDir+"/stats_sample.sh")
}

// ─── utility ─────────────────────────────────────────────────────────────

func sleepUntil(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stopCh:
		return false
	case <-t.C:
		return true
	}
}

func readFirstLine(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if sc.Scan() {
		return sc.Text(), nil
	}
	return "", sc.Err()
}

var _ = readFirstLine

// ─── entrypoint ─────────────────────────────────────────────────────────

func main() {
	showVer := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	resolveWatchdogVersion(hncDir)
	if *showVer {
		fmt.Println("hnc_watchdog", version)
		return
	}
	if watchdogShouldStop() {
		return
	}

	// P1 时区门禁: Android 上 Go 默认 time.Local 恒为 UTC, 必须通过 tzlocal.Location() 对齐系统时区。
	time.Local = tzlocal.Location()

	openLog()
	stopSignals := handleSignals()
	defer stopSignals()
	hardenSelfProcess()
	logf("hnc_watchdog %s starting, pid=%d", version, os.Getpid())

	if !acquireLock() {
		return
	}
	defer releaseLock()
	if watchdogShouldStop() {
		return
	}

	if info, err := os.Lstat(wdShell); err != nil || !info.Mode().IsRegular() {
		logf("FATAL: shell action driver missing at %s, cannot supervise", wdShell)
		releaseLock()
		os.Exit(3)
	}

	var workers sync.WaitGroup
	touchMainLoopStep()
	hsSched.workers = &workers
	workers.Go(heartbeatLoop)
	if err := wdActionsFlushFn(actionsFile, nowFn()); err != nil {
		logf("action stats initial flush: %v", err)
	}

	startLinkWatch(&workers)
	startOffloadSched(&workers)
	workers.Go(alertScanLoop)
	workers.Go(appLimitApplyLoop)
	mainLoop()
	stopWatchdogWorkers(&workers)
	onExit()
	logf("hnc_watchdog exiting normally")
}

const (
	appLimitApplyEvery     = 30 * time.Second
	appLimitDirtyPollFast  = 3 * time.Second
	appLimitEmptyQuietPoll = 60 * time.Second
	appLimitIdlePoll       = 120 * time.Second
)

var appLimitWakeCh = make(chan struct{}, 1)

func wakeAppLimitLoop() {
	select {
	case appLimitWakeCh <- struct{}{}:
	default:
	}
}

// appLimitHasWork 判断当前是否存在单应用限速/应用感知 QoS 的有效配置或待清理残留状态。
// 全空时周期轮询无需每 30 秒 fork 千行 shell 脚本, 仅在检测到 dirty 标记或配置非空时下发。
func appLimitHasWork(dataPath, runPath string) bool {
	if fi, err := os.Stat(filepath.Join(dataPath, "app_limits.flat")); err == nil && fi.Size() > 0 {
		return true
	}
	for _, name := range []string{
		"app_limits.targets",
		"app_limits.devs",
		"app_limits.tree",
		"app_limits.full_state.sig",
		"app_limits_inactive.marker",
		"app_limit.dirty.processing",
		"app_limit.dirty.applying",
	} {
		if _, err := os.Lstat(filepath.Join(runPath, name)); !os.IsNotExist(err) {
			return true
		}
	}
	if pending, err := appQosNeedsCleanup(runPath); pending || err != nil {
		return true
	}
	// 兼容旧版已撤销但只写入换行的签名。非空或无法核实的记录仍需检查。
	sig, sigErr := readWDFile(filepath.Join(runPath, "app_limits.applied.sig"), 8<<10)
	if len(bytes.TrimSpace(sig)) != 0 || (sigErr != nil && !os.IsNotExist(sigErr)) {
		return true
	}
	b, err := readWDFile(filepath.Join(dataPath, "rules.json"), 16<<20)
	if err == nil && bytes.Contains(b, []byte(`"app_qos"`)) {
		var r struct {
			Devices map[string]map[string]interface{} `json:"devices"`
		}
		if json.Unmarshal(b, &r) == nil {
			for _, d := range r.Devices {
				if boolish(d["app_qos"]) {
					return true
				}
			}
		}
	}
	return false
}

// appLimitNextWait 计算 appLimitApplyLoop 下一轮等待时长:
//   - 热点未开: 放宽至 120s(热点开启时由 appLimitWakeCh 即时唤醒);
//   - 空配置且熄屏/无客户端: 放宽至 60s(0 fork);
//   - 空配置且亮屏/有界面: 3s 轻量 stat 检查 app_limit.dirty(0 fork);
//   - 有配置: 亮屏 3s 响应 dirty / 30s 周期下发, 熄屏/无客户端 30s 周期下发。
func appLimitNextWait(idle, hasWork, quietOrNoClients bool, sinceLastApply time.Duration) time.Duration {
	if idle {
		return appLimitIdlePoll
	}
	if !hasWork {
		if quietOrNoClients {
			return appLimitEmptyQuietPoll
		}
		return appLimitDirtyPollFast
	}
	rem := appLimitApplyEvery - sinceLastApply
	if rem < appLimitDirtyPollFast {
		rem = appLimitDirtyPollFast
	}
	if quietOrNoClients {
		return rem
	}
	if appLimitDirtyPollFast < rem {
		return appLimitDirtyPollFast
	}
	return rem
}

func appLimitApplyLoop() {
	script := binDir + "/apply_app_limits.sh"
	dirty := runDir + "/app_limit.dirty"
	// 初始冷却期间若初始化已完成，立即接手通知，不让冷启动后的
	// 应用限速空窗固定持续 45 秒。
	start := time.NewTimer(45 * time.Second)
	select {
	case <-stopCh:
		start.Stop()
		return
	case <-appLimitWakeCh:
		start.Stop()
	case <-start.C:
	}
	var lastApply time.Time
	var retry appLimitRetry
	for {
		idle := hotspotIdleFn()
		hasWork := false
		if !idle {
			hasWork = retry.step(script, dirty, dataDir, runDir, &lastApply)
		}
		s := actSnapshotFn()
		quietOrNoClients := s.OK && (s.Quiet || s.Level == activity.LevelNoClients)
		sinceLast := time.Duration(0)
		if !lastApply.IsZero() {
			if d := nowFn().Sub(lastApply); d > 0 {
				sinceLast = d
			}
		}
		wait := appLimitNextWait(idle, hasWork, quietOrNoClients, sinceLast)
		if pause := retry.remaining(nowFn()); !idle && pause > 0 {
			wait = pause
		}
		tmr := time.NewTimer(wait)
		select {
		case <-stopCh:
			tmr.Stop()
			return
		case <-appLimitWakeCh:
			tmr.Stop()
		case <-tmr.C:
		}
	}
}

var appQosStateFn = readState

func alertScanLoop() {
	cfg := alert.NewConfig(hncDir)
	if !sleepUntil(30 * time.Second) {
		return
	}
	tk := time.NewTicker(alertScanEvery)
	defer tk.Stop()
	for {
		n, err := alert.Run(cfg)
		if err != nil {
			logf("alert scan error: %v", err)
		} else if n > 0 {
			logf("alert scan: emitted %d new alert(s)", n)
		}
		select {
		case <-stopCh:
			return
		case <-tk.C:
		}
	}
}
