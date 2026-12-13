package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// dataplane_restore_finalize_common.go — HNC-07: 恢复收尾的共享结果类型与 Watchdog 协调(平台无关)。
//
// 背景(交接清单 HNC-07): NativeFullRestoreV6 在释放数据面锁后重放根带宽仲裁结果; 一键修复执行
// tc_manager.sh restore, 刷新去重缓存并重放 Express。脚本从持久配置恢复静态上限 —— 若温控或自适应
// 上限更低, 动态结果可能在恢复期间丢失; ReplayAfterRestore 与 Express 重放还丢弃了返回错误。
//
// 这里把「恢复之后必须做的收尾」收敛成一个统一入口(实现见 dataplane_restore_finalize.go):
// 确认接口与 ifindex 仍有效 → 作废缓存 → 重算并强制应用仲裁值 → 按依赖重放活跃策略 → 读回核验,
// 并把每一步的错误都传播出来(区分「已下发」与「已核验」)。
//
// Watchdog / 脚本恢复与 HTTPD 的协调: tc_manager.sh restore 成功后只写一个完成标记,
// 由 HTTPD 低频轮询消费一次并执行收尾; 收尾绝不回调 tc_manager.sh restore, 因此不会重复重建或递归。

const (
	restoreDoneMarkerName  = "tc_restore_done"
	restoreWorkingName     = "tc_restore_done.working"
	restoreMaxAttempts     = 5
	restoreFinalizePollDur = 30 * time.Second
)

// restoreFinalizeResult 一次恢复收尾的结构化结果。
type restoreFinalizeResult struct {
	OK     bool
	Status string
	Detail string

	Iface   string
	Ifindex int
	// IfindexChanged: 接口名相同但 ifindex 与恢复开始时不同(接口被重建)。
	IfindexChanged bool
	// Retryable: 本次没有改动任何规则, 只是暂时无法执行(无热点 / 接口不可用 / 锁忙)。
	Retryable bool

	RootActive   bool
	RootApplied  bool
	RootVerified bool
	// RootVerifyUnavailable: 已下发但当前读不回内核(无法核验, 不等于不一致)。
	RootVerifyUnavailable bool
	RootErr               string

	ExpressActive   bool
	ExpressApplied  bool
	ExpressVerified bool
	ExpressDownOnly bool
	// ExpressVerifyUnavailable: 同上, 已重放但当前读不回内核。
	ExpressVerifyUnavailable bool
	ExpressErr               string

	Errors []string
}

func (r restoreFinalizeResult) onlyExpressDownstream() bool {
	return r.ExpressDownOnly && r.RootVerified && !r.IfindexChanged && len(r.Errors) == 1
}

func (r *restoreFinalizeResult) addErr(format string, args ...interface{}) {
	r.Errors = append(r.Errors, fmt.Sprintf(format, args...))
}

// ── 完成标记 ────────────────────────────────────────────────────────────────

func restoreMarkerPath(hncDir, name string) string {
	return filepath.Join(hncDir, "run", name)
}

// writeRestoreDoneMarker 原子落盘完成标记(脚本侧写入同格式; Go 侧用于重试重排与测试)。
func writeRestoreDoneMarker(hncDir, iface string, ifindex, attempt int) error {
	if strings.TrimSpace(hncDir) == "" || !isValidHotspotIfaceName(iface) || ifindex < 0 || attempt < 0 || attempt >= restoreMaxAttempts {
		return fmt.Errorf("invalid restore marker")
	}
	if err := os.MkdirAll(filepath.Join(hncDir, "run"), 0o755); err != nil {
		return err
	}
	body := fmt.Sprintf("iface=%s ifindex=%d attempt=%d epoch=%d\n",
		strings.TrimSpace(iface), ifindex, attempt, time.Now().Unix())
	return writeFileAtomicWithPerm(restoreMarkerPath(hncDir, restoreDoneMarkerName), []byte(body), 0600)
}

func parseRestoreMarker(b []byte) (iface string, ifindex, attempt int) {
	seen := make(map[string]bool, 4)
	for _, f := range strings.Fields(string(b)) {
		key, val, ok := strings.Cut(f, "=")
		if !ok || seen[key] {
			return "", 0, -1
		}
		seen[key] = true
		var err error
		switch key {
		case "iface":
			iface = val
		case "ifindex":
			ifindex, err = strconv.Atoi(val)
		case "attempt":
			attempt, err = strconv.Atoi(val)
		case "epoch":
			_, err = strconv.ParseUint(val, 10, 64)
		default:
			return "", 0, -1
		}
		if err != nil {
			return "", 0, -1
		}
	}
	if !isValidHotspotIfaceName(iface) || !seen["ifindex"] || !seen["attempt"] || ifindex < 0 || attempt < 0 || attempt >= restoreMaxAttempts {
		return "", 0, -1
	}
	return iface, ifindex, attempt
}

// 持有 restoreFinalizeMu。恢复中断留下的 working，较新的完整重放可取代它。
// 脚本在收尾期间发布的新 done 始终留给下一轮，不能盲删或覆盖。
func consumeRestoreDoneMarker(hncDir string) bool {
	work := restoreMarkerPath(hncDir, restoreWorkingName)
	err := os.Rename(restoreMarkerPath(hncDir, restoreDoneMarkerName), work)
	if err == nil {
		return true
	}
	if !os.IsNotExist(err) {
		log.Printf("restore claim: %v", err)
		return false
	}
	_, err = os.Lstat(work)
	return err == nil
}

func readRestoreWorking(hncDir string) (iface string, ifindex, attempt int, ok bool) {
	b, _, err := readBackupRegular(restoreMarkerPath(hncDir, restoreWorkingName), 512)
	if err != nil {
		return "", 0, 0, false
	}
	i, idx, att := parseRestoreMarker(b)
	return i, idx, att, att >= 0
}

func discardRestoreWorking(hncDir string) {
	if err := os.Remove(restoreMarkerPath(hncDir, restoreWorkingName)); err != nil && !os.IsNotExist(err) {
		log.Printf("restore release: %v", err)
	}
}

// 在原工作记录上原子增加已用次数。硬链接可用时无覆盖地重新排队，
// 不支持链接时下一轮会继续消费 working，仍然执行相同的重试上限。
func deferRestoreWorking(dir, iface string, idx, attempt int) error {
	work := restoreMarkerPath(dir, restoreWorkingName)
	body := fmt.Sprintf("iface=%s ifindex=%d attempt=%d epoch=%d\n", iface, idx, attempt, time.Now().Unix())
	if err := writeFileAtomicWithPerm(work, []byte(body), 0600); err != nil {
		return err
	}
	err := os.Link(work, restoreMarkerPath(dir, restoreDoneMarkerName))
	if err == nil || os.IsExist(err) {
		discardRestoreWorking(dir)
	}
	return nil
}

// 手动修复和原生全量恢复共享收尾。只消费本次脚本发布的同接口记录。
// 失败时由调用方登记 pending，禁止后来的脚本完成记录被旧任务删除。
func finishRestoreNow(s *server, iface string, idx int, script bool) restoreFinalizeResult {
	restoreFinalizeMu.Lock()
	defer restoreFinalizeMu.Unlock()
	claimed := false
	if script && consumeRestoreDoneMarker(s.hncDir) {
		got, n, _, ok := readRestoreWorking(s.hncDir)
		claimed = ok && got == iface && (idx <= 0 || n <= 0 || n == idx)
	}
	res := finalizeDataplaneRestore(s, s.hncDir, iface, idx)
	recordRestoreFinalize(res)
	if claimed && (res.OK || res.onlyExpressDownstream()) {
		discardRestoreWorking(s.hncDir)
	}
	return res
}

// ── 收尾串行化与最近一次结果 ────────────────────────────────────────────────

var restoreFinalizeMu sync.Mutex

var restoreFinalizeState struct {
	mu       sync.Mutex
	last     restoreFinalizeResult
	lastUnix int64
}

func recordRestoreFinalize(res restoreFinalizeResult) {
	restoreFinalizeState.mu.Lock()
	restoreFinalizeState.last = res
	restoreFinalizeState.lastUnix = time.Now().Unix()
	restoreFinalizeState.mu.Unlock()
}

// lastRestoreFinalizeResult 返回最近一次恢复收尾结果(只读快照, 供诊断与测试读取)。
func lastRestoreFinalizeResult() (restoreFinalizeResult, int64) {
	restoreFinalizeState.mu.Lock()
	defer restoreFinalizeState.mu.Unlock()
	return restoreFinalizeState.last, restoreFinalizeState.lastUnix
}

// restoreFinalizeLoop 低频轮询脚本恢复完成标记(只做 stat/rename, 不启动任何外部命令)。
func (s *server) restoreFinalizeLoop(stop <-chan struct{}) {
	if s == nil || strings.TrimSpace(s.hncDir) == "" {
		return
	}
	tk := time.NewTicker(restoreFinalizePollDur)
	defer tk.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-tk.C:
			s.consumeRestoreDoneOnce()
			s.retryDeferredRoot(now)
		}
	}
}

// consumeRestoreDoneOnce 消费一次脚本恢复完成标记并执行统一收尾(重试有上限, 失败不静默)。
func (s *server) consumeRestoreDoneOnce() {
	if !s.actionMu.TryLock() {
		return
	}
	defer s.actionMu.Unlock()
	restoreFinalizeMu.Lock()
	defer restoreFinalizeMu.Unlock()
	if cleanupRulesSuppressed(s.hncDir) || !consumeRestoreDoneMarker(s.hncDir) {
		return
	}
	iface, ifidx, attempt, ok := readRestoreWorking(s.hncDir)
	if !ok {
		discardRestoreWorking(s.hncDir)
		log.Printf("restore finalize: invalid or unreadable marker")
		return
	}
	active := readHotspotIfaceName(s.hncDir)
	if active != "" && active != iface {
		discardRestoreWorking(s.hncDir)
		log.Printf("restore finalize: interface retired %s, current %s", iface, active)
		return
	}
	res := restoreFinalizeResult{Status: actionStatusPendingSync, Retryable: true, Iface: iface, Ifindex: ifidx, Detail: "hotspot inactive"}
	if active == iface {
		res = finalizeDataplaneRestore(s, s.hncDir, iface, ifidx)
	}
	recordRestoreFinalize(res)
	if res.OK || res.onlyExpressDownstream() {
		discardRestoreWorking(s.hncDir)
		log.Printf("restore finalize %s (iface=%s ifindex=%d changed=%v)", res.Status, res.Iface, res.Ifindex, res.IfindexChanged)
		return
	}
	if attempt+1 < restoreMaxAttempts {
		if err := deferRestoreWorking(s.hncDir, iface, ifidx, attempt+1); err == nil {
			log.Printf("restore finalize deferred (attempt %d/%d): %s", attempt+1, restoreMaxAttempts, res.Detail)
			return
		} else {
			log.Printf("restore finalize: failed to record retry: %v", err)
		}
	}
	discardRestoreWorking(s.hncDir)
	log.Printf("restore finalize failed (attempt %d): %s", attempt, res.Detail)
}
