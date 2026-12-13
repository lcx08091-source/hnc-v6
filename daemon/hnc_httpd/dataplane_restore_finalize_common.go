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
	// ExpressVerifyUnavailable: 同上, 已重放但当前读不回内核。
	ExpressVerifyUnavailable bool
	ExpressErr               string

	Errors []string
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
	if strings.TrimSpace(hncDir) == "" {
		return fmt.Errorf("writeRestoreDoneMarker: empty hncDir")
	}
	if err := os.MkdirAll(filepath.Join(hncDir, "run"), 0o755); err != nil {
		return err
	}
	body := fmt.Sprintf("iface=%s ifindex=%d attempt=%d epoch=%d\n",
		strings.TrimSpace(iface), ifindex, attempt, time.Now().Unix())
	tmp := restoreMarkerPath(hncDir, restoreDoneMarkerName+".tmp")
	if err := os.WriteFile(tmp, []byte(body), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, restoreMarkerPath(hncDir, restoreDoneMarkerName)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func parseRestoreMarker(b []byte) (iface string, ifindex, attempt int) {
	for _, f := range strings.Fields(string(b)) {
		kv := strings.SplitN(f, "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "iface":
			iface = kv[1]
		case "ifindex":
			ifindex, _ = strconv.Atoi(kv[1])
		case "attempt":
			attempt, _ = strconv.Atoi(kv[1])
		}
	}
	return iface, ifindex, attempt
}

// consumeRestoreDoneMarker 原子消费标记(rename → .working); 已被并发消费者拿走时返回 false。
func consumeRestoreDoneMarker(hncDir string) bool {
	return os.Rename(
		restoreMarkerPath(hncDir, restoreDoneMarkerName),
		restoreMarkerPath(hncDir, restoreWorkingName),
	) == nil
}

func readRestoreWorking(hncDir string) (iface string, ifindex, attempt int, ok bool) {
	b, err := os.ReadFile(restoreMarkerPath(hncDir, restoreWorkingName))
	if err != nil {
		return "", 0, 0, false
	}
	i, idx, att := parseRestoreMarker(b)
	return i, idx, att, true
}

// dropRestoreDoneMarker 清理标记: 本次已由 HTTPD 自行收尾时调用, 避免轮询重复重放。
func dropRestoreDoneMarker(hncDir string) {
	if strings.TrimSpace(hncDir) == "" {
		return
	}
	_ = os.Remove(restoreMarkerPath(hncDir, restoreDoneMarkerName))
	_ = os.Remove(restoreMarkerPath(hncDir, restoreWorkingName))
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
	restoreFinalizeMu.Lock()
	defer restoreFinalizeMu.Unlock()
	if !consumeRestoreDoneMarker(s.hncDir) {
		return
	}
	iface, ifidx, attempt, ok := readRestoreWorking(s.hncDir)
	_ = os.Remove(restoreMarkerPath(s.hncDir, restoreWorkingName))
	if !ok {
		return
	}
	res := finalizeDataplaneRestore(s, s.hncDir, iface, ifidx)
	recordRestoreFinalize(res)
	if res.OK {
		log.Printf("restore finalize ok (iface=%s ifindex=%d changed=%v)", res.Iface, res.Ifindex, res.IfindexChanged)
		return
	}
	if res.Retryable && attempt+1 < restoreMaxAttempts {
		if err := writeRestoreDoneMarker(s.hncDir, res.Iface, res.Ifindex, attempt+1); err == nil {
			log.Printf("restore finalize deferred (attempt %d/%d): %s", attempt+1, restoreMaxAttempts, res.Detail)
			return
		}
	}
	log.Printf("restore finalize failed (attempt %d): %s", attempt, res.Detail)
}
