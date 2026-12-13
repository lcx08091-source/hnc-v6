package main

import (
	"context"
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

// 冷启动时重放规则可能需要数十秒。长任务的超时加上读完管道的时间
// 必须小于 mainLoopHbMaxStale。
// 其他短任务沿用原有超时。
const restoreScriptTimeout = 80 * time.Second

func watchdogActionTimeout(name string) time.Duration {
	switch name {
	case "full_init", "full_restore", "restore_rules", "restore_aux", "migrate", "cleanup_stale_rules":
		return restoreScriptTimeout
	default:
		return actionTimeout
	}
}

func invokeAction(ctx context.Context, root, driver, name string, args ...string) actionResult {
	argv := append([]string{driver, "action", name}, args...)
	cmd := safeexec.Harden(exec.CommandContext(ctx, shellPath(), argv...), 2*time.Second)
	cmd.Env = append(os.Environ(), "HNC_DIR="+root, "HNC="+root, "HNC_WATCHDOG_GO=1")
	out, rc, err := watchdogCapture(ctx, cmd, wdControlLimit, false)
	if rc < 0 {
		return actionResult{exitCode: -1, err: fmt.Errorf("action %s: %w", name, err)}
	}
	return actionResult{exitCode: rc, stdout: strings.TrimSpace(string(out))}
}

// 运行快照只接受普通文件。即使 run/ 目录内容异常，
// 主循环也不能阻塞在 FIFO 的 open(2) 上或无限读取设备文件。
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

// 辅助步骤失败时，不重建正常的网络队列，也不占用全量恢复的次数。
// 待处理标记由脚本管理和清除。即使脚本成功退出，
// 只要待办仍未完成就要退避后再试。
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
	_, markerErr := os.Lstat(filepath.Join(natRunDir, "watchdog_restore_pending"))
	if (res.exitCode == 0 || res.exitCode == 8) && res.err == nil && os.IsNotExist(markerErr) && activeGeneration(job.iface, job.idx) {
		*r = auxiliaryRecovery{}
		// HNC_WATCHDOG_GO=1 时，这两步分别交给原有循环处理。
		if job.stage == "offload" || job.stage == "aux" {
			wakeOffloadPlan()
		}
		if job.stage == "app" || job.stage == "aux" {
			wakeAppLimitLoop()
		}
		return
	}
	r.since = nowFn()
	r.delay = min(max(time.Minute, r.delay*2), 15*time.Minute)
	logf("auxiliary restore %s on %s/%d pending rc=%d err=%v retry=%s", job.stage, job.iface, job.idx, res.exitCode, res.err, r.delay)
}

// 不支持 HTB 的结论只对本次探测的热点接口代次有效。
// 等待期间保留待处理的变更通知，
// 结论过期或接口改变后立即重试。
func appQueuesUnavailable(runPath string, now time.Time) bool {
	state := appQosStateFn()
	if state.kind != stateActive {
		return false
	}
	probe, ok := activeCapabilities(runPath, state.iface, readPositiveIfIndex(state.iface), now)
	return ok && !probe.htb
}
