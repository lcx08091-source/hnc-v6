package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var errExpressUnverified = errors.New("护航操作未通过原生安全核验")

type expressDiskState struct {
	VectorExpressDataplaneSpec
	CleanupPending bool `json:"cleanup_pending,omitempty"`
}

// 有效的旧激活记录需要在首轮重新核实。只有近期记录可以在首轮之前兼容重放。
// 即使已过重放窗口，仍可能有上个进程遗留的队列需要归还。
func savedExpressState(dir string) (review bool, replayPct int) {
	path := filepath.Join(dir, "run", "vector_express_state.json")
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return false, 0
	}
	b, _, err := readRegularSnapshot(path, st, expressConfigLimit)
	var spec expressDiskState
	if err != nil || json.Unmarshal(b, &spec) != nil {
		return false, 0
	}
	if spec.CleanupPending {
		return true, 0
	}
	if !spec.Active || spec.BgPoolCeilPct < 50 || spec.BgPoolCeilPct > 98 {
		return false, 0
	}
	now := time.Now()
	age := now.Sub(st.ModTime())
	if age < -5*time.Second || age > 2*time.Minute ||
		(spec.UpdatedAt != 0 && (spec.UpdatedAt < now.Unix()-120 || spec.UpdatedAt > now.Unix()+5)) {
		return true, 0
	}
	return true, spec.BgPoolCeilPct
}

func (e *vectorExpressEngine) beginExpressIntentLocked(spec VectorExpressDataplaneSpec) {
	// 持续仅下行可能已用尽启用时的重检次数。归还是独立操作，单独计退避。
	if spec.Active != e.lastApplied.Active {
		e.dpFailures = 0
	}
	e.lastApplied = spec
	e.dpApplySeq++
	e.dpCheckAfter = time.Time{}
	e.dpStatus, e.dpMode, e.dpDetail = "pending_sync", "", "等待核验护航队列和流量标记"
}

func (e *vectorExpressEngine) recheckDueLocked(now time.Time) bool {
	return !e.dpCheckAfter.IsZero() && (e.dpApplySeq == 0 || !now.Before(e.dpCheckAfter))
}

// 空闲时只为失败的归还安排有限次补偿。耗尽后等下一次活动变化，
// 不为每分钟一次的重试常驻唤醒。已归还、启用中、未知能力都不设表。
func (e *vectorExpressEngine) releaseRetry() (time.Time, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dpCheckAfter, !e.lastApplied.Active && e.dpFailures > 0 && e.dpFailures <= 3 &&
		(e.dpStatus == "failed" || e.dpStatus == "partial") && !e.dpCheckAfter.IsZero()
}

func (e *vectorExpressEngine) resultLocked() (string, string, string) {
	if e.configError != "" {
		return "failed", "", e.configError
	}
	if e.dpStatus == "" {
		return "unknown", "", "未确认护航执行结果"
	}
	return e.dpStatus, e.dpMode, e.dpDetail
}

type expressOutcome struct{ status, mode, detail string }

func expressReceipt(active bool, rc int, raw string) (string, error) {
	mode := "off"
	if active {
		mode = "on"
	}
	// 仅接受唯一、完整的最终三行，命令过程中曾出现的结果不可充当本次回执。
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(raw, "\r\n", "\n")), "\n")
	if len(lines) < 3 {
		return "", errors.New("兼容执行缺少完整回执")
	}
	for _, l := range lines[:len(lines)-3] {
		if strings.HasPrefix(strings.TrimSpace(l), "VECTOR_") {
			return "", errors.New("兼容执行出现冲突回执")
		}
	}
	end := lines[len(lines)-3:]
	if end[0] != "VECTOR_EXPRESS="+mode || end[2] != "VECTOR_VERIFY=verified" {
		return "", errors.New("兼容执行未确认目标状态")
	}
	switch {
	case active && rc == 8 && end[1] == "VECTOR_APPLY_MODE=down_only":
		return "down_only", errExpressDownOnly
	case active && rc == 0 && end[1] == "VECTOR_APPLY_MODE=full":
		return "full", nil
	case !active && rc == 0 && end[1] == "VECTOR_APPLY_MODE=off":
		return "off", nil
	}
	return "", fmt.Errorf("兼容执行结果与退出码不一致 (%d)", rc)
}

func (e *vectorExpressEngine) applyExpressTC(dir string, j expressDataplaneJob) (string, error) {
	mode := "off"
	if j.active {
		mode = "full"
	}
	var err error
	if e.nativeApplyFn != nil {
		err = e.nativeApplyFn(dir, j.active, v6ExpressDefaultMark, j.bgCeilKbps)
	} else {
		err = ApplyVectorExpressNative(dir, j.active, v6ExpressDefaultMark, j.bgCeilKbps, j.upBgCeilKbps)
	}
	if err == nil {
		return mode, nil
	}
	if errors.Is(err, errExpressDownOnly) {
		return "down_only", err
	}
	if errors.Is(err, errExpressUnverified) {
		return "", err
	}
	iface := j.iface
	if !j.active && iface == "" {
		iface = j.lastActiveIface
	}
	if !isValidHotspotIfaceName(iface) || iface == "ifb0" {
		return "", err
	}
	if j.active && readHotspotIfaceName(dir) != iface {
		return "", errors.New("热点接口已经改变")
	}
	fallback := runBin
	if e.fallbackCmdFn != nil {
		fallback = e.fallbackCmdFn
	}
	args := []string{"vector_express", iface, "off", "100"}
	if j.active {
		// 脚本对两侧刚刚核实的实际根独立计算比例，未配置上行时保留根速率。
		args = []string{"vector_express", iface, "on", strconv.Itoa(j.bgCeilPct)}
	}
	rc, out := fallback(dir, "tc_manager.sh", args...)
	if j.active && readHotspotIfaceName(dir) != iface {
		return "", errors.New("兼容执行期间热点接口改变")
	}
	return expressReceipt(j.active, rc, out)
}

func (e *vectorExpressEngine) runExpressJob(dir string, j expressDataplaneJob) expressOutcome {
	if !e.isDataplaneEnabled(dir) {
		return expressOutcome{"unknown", "", "当前环境无法确认护航规则"}
	}
	if j.hotspotOff {
		invalidate := InvalidateDataplaneReconcileNative
		if e.invalidateFn != nil {
			invalidate = e.invalidateFn
		}
		defer invalidate(dir, "")
	}
	if j.active && dir != "" && useNativeDataplane(dir) &&
		(j.iface == "" || readHotspotIfaceName(dir) != j.iface) {
		return expressOutcome{"failed", "", "热点接口已变更，等待重新核验"}
	}
	markErr := e.syncExpressMangleDataplane(dir, j.active, j.escortedMACs)
	if markErr != nil && j.active {
		return expressOutcome{"failed", "", "未确认双栈流量标记，暂停下发新的护航队列"}
	}
	// 退出时仍需尝试归还队列，任一方向清理失败均不可对外报告为已完成。
	mode, tcErr := e.applyExpressTC(dir, j)
	if markErr != nil {
		return expressOutcome{"partial", "", "双栈流量标记未完全清理"}
	}
	if errors.Is(tcErr, errExpressDownOnly) {
		return expressOutcome{"partial", mode, errExpressDownOnly.Error()}
	}
	if tcErr != nil {
		if errors.Is(tcErr, errExpressUnverified) {
			return expressOutcome{"partial", "", "队列归属、接口或写入结果未确认，已停止覆盖"}
		}
		return expressOutcome{"failed", "", "未确认护航队列和速率，请检查热点与内核能力"}
	}
	if j.active {
		return expressOutcome{"verified", mode, "已核实队列和标记，上行仅匹配可提前识别的实时流量"}
	}
	return expressOutcome{"verified", "off", "已核实护航规则清理"}
}

func (e *vectorExpressEngine) saveExpressResult(j expressDataplaneJob, out expressOutcome) error {
	path := e.stateRunPath()
	if !j.spec.Active || out.status != "verified" && out.mode != "down_only" {
		// 未核实的旧激活文件不能在下一次恢复后重新开启护航。
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return nil
		}
	}
	saved := expressDiskState{VectorExpressDataplaneSpec: j.spec}
	if out.status != "verified" && out.mode != "down_only" {
		saved.CleanupPending = true
		saved.Active = false
		saved.HwOffloadBypass = false
		saved.BgPoolCeilPct = 100
		saved.EscortedMACs = []string{}
	}
	data, err := json.MarshalIndent(saved, "", "  ")
	if err != nil {
		return err
	}
	if err = backupDirCheck(filepath.Dir(path), false); err != nil {
		return err
	}
	return writeFileAtomicWithPerm(path, data, 0600)
}

func (e *vectorExpressEngine) executeDataplaneJob(j expressDataplaneJob) {
	dir := ""
	if e.srv != nil {
		dir = e.srv.hncDir
	}
	e.mu.Lock()
	current := e.dpApplySeq == j.seq
	e.mu.Unlock()
	if !current {
		return
	}
	// 旧的 active 回执不能授权重启后的进程在归还途中重新启动护航。
	// 先在同一文件标记待清理。写入失败也要尝试归还并核验最终状态。
	if !j.active && dir != "" {
		if review, _ := savedExpressState(dir); review {
			if err := e.saveExpressResult(j, expressOutcome{status: "pending_sync"}); err != nil {
				log.Printf("vector express: cannot persist pending release: %v", err)
			}
		}
	}
	out := e.runExpressJob(dir, j)
	e.mu.Lock()
	current = e.dpApplySeq == j.seq
	e.mu.Unlock()
	if !current {
		return
	}
	if j.hook != nil {
		if err := j.hook(j.spec); err != nil {
			out = expressOutcome{"failed", "", "护航下发回调失败"}
		}
	}
	if dir != "" && out.status != "unknown" {
		if err := e.saveExpressResult(j, out); err != nil {
			out = expressOutcome{"partial", out.mode, "护航状态保存失败，恢复时需重新核验"}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dpApplySeq != j.seq {
		return
	}
	e.dpStatus, e.dpMode, e.dpDetail = out.status, out.mode, out.detail
	e.dpCheckAfter = time.Time{}
	switch out.status {
	case "verified":
		e.dpFailures = 0
		if j.active {
			e.dpCheckAfter = time.Now().Add(45 * time.Second)
		}
	case "partial", "failed":
		e.dpFailures = min(e.dpFailures+1, 5)
		e.dpCheckAfter = time.Now().Add(min(time.Minute, 5*time.Second<<(e.dpFailures-1)))
		if !j.active && !j.hotspotOff && e.dpFailures <= 3 {
			// 无客户端时巡检已停表，通知循环为本次异步归还安排退避。
			e.Wake()
		}
	}
}

// 调用时已退出跨进程 TC 锁。队列仍由单消费者执行，根变更后的旧请求不能越过撤销。
func (e *vectorExpressEngine) replayCurrent() (bool, error) {
	e.mu.Lock()
	if !e.cfg.Enabled || !e.isActive() {
		hasDecision := e.dpApplySeq != 0 || !e.cfg.Enabled
		e.mu.Unlock()
		return hasDecision, nil
	}
	seq, spec, hook := e.prepareDataplaneLocked(time.Now(), true, e.escortedMACs)
	e.mu.Unlock()
	e.commitDataplaneUnlocked(seq, spec, hook)
	e.WaitDataplaneIdle()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dpApplySeq != seq {
		return true, errors.New("护航目标已经改变")
	}
	if e.dpStatus == "verified" && e.dpMode == "full" {
		return true, nil
	}
	if e.dpStatus == "partial" && e.dpMode == "down_only" && e.dpDetail == errExpressDownOnly.Error() {
		return true, errExpressDownOnly
	}
	return true, fmt.Errorf("护航状态未确认 (%s): %s", e.dpStatus, e.dpDetail)
}
