package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func limitSnapshotConflict() actionResp {
	return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: "设备清单过期或不可用，未更改限速。请在设备列表刷新后重试。"}
}

func nativeLimitFailure(res limitNativeResult) actionResp {
	if res.Precondition != "" {
		return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: res.Precondition}
	}
	if res.Steps["repair"] == actionStepFailed || res.Steps["app_limits"] == actionStepFailed {
		return actionResp{Error: "partial", Status: actionStatusPartial, Detail: strings.TrimSpace(res.Cause + " " + res.VerifyErr + " " + res.CompensateErr), Steps: res.Steps}
	}
	if res.Busy {
		return limitScriptFailure(12, res.Cause, res.Steps)
	}
	detail := "limit partially applied and not restored: " + res.Cause
	if res.CompensateErr != "" {
		detail += "; compensate: " + res.CompensateErr
	}
	if res.VerifyErr != "" {
		detail += "; verify: " + res.VerifyErr
	}
	return actionResp{Error: "partial", Detail: detail, Status: actionStatusPartial, Steps: res.Steps}
}

// 脚本可能将 tc 退出码包装成错误文本。忙、冲突和部分生效的处理方式不同。
func limitScriptFailure(rc int, out string, steps map[string]string) actionResp {
	r := actionResp{Error: "apply failed", Detail: strings.TrimSpace(out), Status: actionStatusFailed, Steps: steps}
	isTC := func(n int) bool {
		return rc == n || (strings.Contains(out, "tc ") && strings.Contains(out, fmt.Sprintf("rc=%d)", n)))
	}
	// 仅信任动作进程以 rc=1 输出的唯一错误行末尾的精确回执。
	// 外层超时、子命令日志、重复或互相冲突的字段都不能解除待恢复状态。
	pending := strings.Contains(out, "limit_repair_pending=")
	ackCount := strings.Count(out, "limit_rollback=") + strings.Count(out, "limit_reconciled=")
	valid := rc == 1 && !pending && ackCount == 1 && strings.HasPrefix(r.Detail, "error: ") && !strings.ContainsAny(r.Detail, "\r\n")
	rolledBack := valid && strings.HasSuffix(r.Detail, " limit_rollback=verified")
	reconciled := valid && strings.HasSuffix(r.Detail, " limit_reconciled=verified")
	switch {
	case rc == 1 && r.Detail == "error: app_limits_notify=failed limit_repair_pending=1":
		// 只有 limit_finish 在核过 TC 回执和最终配置后，才会发出这一整行。
		r.Error, r.Status = "partial", actionStatusPartial
		r.Detail = "设备限速已核验，应用队列未收到更新通知，等待恢复。"
		return r.withStep("readback", actionStepVerified).withStep("app_limits", actionStepFailed)
	case reconciled:
		r.Error, r.Status = "partial", actionStatusPartial
		return r.withStep("reconcile", actionStepVerified)
	case pending || rc < 0 || rc == 124 || rc == 125 || rc == 75 || !rolledBack && (ackCount > 0 || isTC(14) || strings.Contains(out, "partial_json_fail=")):
		r.Error, r.Status = "partial", actionStatusPartial
	case isTC(11) || isTC(12) || strings.Contains(out, "TC_ACTION_BUSY=1"):
		r.Error = "tc_busy"
		r.Detail = "流量控制队列正在更新，限速操作未完成。请稍后重试。"
	case isTC(13):
		r.Error = "conflict"
	case isTC(66) || strings.Contains(out, "uplink shaping unsupported"):
		r.Error, r.Status = "unsupported", actionStatusUnsupported
		r = r.withStep(limitStepUp, actionStepUnsupported)
	}
	if rolledBack {
		return r.withStep("rollback", actionStepCompensated)
	}
	return r
}

func scriptLimitError(dir string, rc int, out string) actionResp {
	r := limitScriptFailure(rc, out, nil)
	if r.Status == actionStatusPartial && r.Steps["reconcile"] != actionStepVerified {
		if err := markLimitRepair(dir); err != nil {
			r.Detail += "; 恢复标记失败: " + err.Error()
			return r.withStep("repair", actionStepFailed)
		}
		return r.withStep("repair", actionStepPending)
	}
	return r
}

// 动作脚本回传的是本次实际写入的槽位。旧版本没有这项时，只有此前
// 已经存在的槽位可供核对，不能让迟到的失败回执改写另一台设备的目标。
type scriptLimitPath struct {
	mode, iface string
	idx, ifb    int
}

func readScriptLimitPath(out string) (scriptLimitPath, error) {
	var p scriptLimitPath
	if !strings.Contains(out, "limit_apply_mode=") && !strings.Contains(out, "limit_ifindex=") && !strings.Contains(out, "limit_ifb=") && !strings.Contains(out, "limit_iface=") {
		return p, nil // 旧脚本未明确回传模式，仍按既有严格路径核验。
	}
	mode, m := limitReceiptValue(out, "limit_apply_mode")
	iface, d := limitReceiptValue(out, "limit_iface")
	idx, i := limitReceiptValue(out, "limit_ifindex")
	ifb, u := limitReceiptValue(out, "limit_ifb")
	ap, n := strconv.Atoi(idx)
	ifbIdx, e := strconv.Atoi(ifb)
	if !m || !d || !i || !u || !isValidHotspotIfaceName(iface) || n != nil || ap <= 0 || idx != strconv.Itoa(ap) ||
		ifb != "-" && (e != nil || ifbIdx <= 0 || ifbIdx == ap || ifb != strconv.Itoa(ifbIdx)) ||
		(mode != "full" && mode != "full_police" && mode != "down_only") || !limitReceipt(out, "limit_verified", "1") {
		return p, fmt.Errorf("限速路径回执不完整或冲突")
	}
	return scriptLimitPath{mode, iface, ap, ifbIdx}, nil
}

type scriptLimitIntent struct {
	path             scriptLimitPath
	down, up, target string
	mid              int
	enabled, pending bool
}

func scriptLimitSlot(out string, before map[string]any) int {
	old := anyToRuleInt(before["mark_id"])
	if !strings.Contains(out, "limit_mid=") {
		return old
	}
	value, ok := limitReceiptValue(out, "limit_mid")
	mid, err := strconv.Atoi(value)
	if !ok || err != nil || mid < 1 || mid > 99 || strconv.Itoa(mid) != value || old > 0 && mid != old {
		return -1
	}
	return mid
}

func (w scriptLimitIntent) mismatch(dm map[string]any) error {
	if w.mid < 0 || w.mid > 0 && anyToRuleInt(dm["mark_id"]) != w.mid {
		return errLimitChanged
	}
	if dm == nil || anyToRuleBool(dm["limit_enabled"]) != w.enabled || anyToRuleBool(dm["limit_pending_sync"]) != w.pending {
		return fmt.Errorf("脚本限速保存状态与请求不一致")
	}
	for key, want := range map[string]string{"down_mbps": w.down, "up_mbps": w.up, "limit_target_up_mbps": w.target} {
		got, e1 := mbpsStrToBytesPerSec(anyToRuleString(dm[key]))
		expected, e2 := mbpsStrToBytesPerSec(want)
		if e1 != nil || e2 != nil || got != expected {
			return fmt.Errorf("脚本限速字段 %s 与请求不一致", key)
		}
	}
	return nil
}

// 脚本持久化后读回出现分歧，仅撤销仍与该请求相符的限速字段。
// 保留其它规则、后来写入的用户意图和 mark_id，供完整恢复定位残留。
func repairScriptLimit(dir, mac string, before map[string]any, want scriptLimitIntent, r actionResp) actionResp {
	lease, err := acquireNativeDataplaneLease(dir, "limit_recheck")
	if err == nil {
		err = rulesStore.Mutate(dir, func(root map[string]any) error {
			if !lease.current() {
				return errLimitChanged
			}
			dm, _, e := inspectDeviceSlots(root, mac)
			if e != nil {
				return e
			}
			// 配置不再等于本次写入的完整结果时，只请求按最新意图恢复。
			if want.mid <= 0 || want.mismatch(dm) != nil {
				return errLimitChanged
			}
			// 先记录受影响的槽位，再回写原配置。规则未启用时普通重放不会清掉残留队列。
			ticket, err := beginLimitRepair(dir, mac, want.mid)
			if err != nil {
				return err
			}
			if !lease.current() || ticket.previous {
				return errLimitChanged
			}
			for _, key := range []string{"limit_enabled", "down_mbps", "up_mbps", "limit_target_up_mbps", "limit_pending_sync"} {
				if old, ok := before[key]; ok {
					dm[key] = old
				} else {
					delete(dm, key)
				}
			}
			return nil
		})
		lease.release()
	}
	if err == nil && want.path.mode != "" {
		// 释放原生锁后交还脚本持锁复核同一槽、代次和最新意图，失败才转入异步恢复。
		ifb := "-"
		if want.path.ifb > 0 {
			ifb = strconv.Itoa(want.path.ifb)
		}
		rc, out := runBin(dir, "tc_manager.sh", "repair_limit", want.path.iface, strconv.Itoa(want.mid), mac, strconv.Itoa(want.path.idx), ifb)
		if _, e := os.Lstat(limitRepairPath(dir, want.mid)); rc == 0 && strings.TrimSpace(out) == "LIMIT_ROLLBACK=verified" && os.IsNotExist(e) {
			return r.withStep("rollback", actionStepCompensated).withStep("repair", actionStepVerified)
		}
	}
	if err != nil {
		r.Detail += "; 撤销限速配置失败: " + err.Error()
		r = r.withStep("rollback", actionStepFailed)
	}
	if err := markLimitRepair(dir); err != nil {
		r.Detail += "; 恢复标记失败: " + err.Error()
		return r.withStep("repair", actionStepFailed)
	}
	return r.withStep("repair", actionStepPending)
}

// 只解析动作脚本独立的 ok 回执行；重复、冲突、子串或其他日志中的字段不能证明生效。
func limitReceiptValue(out, key string) (string, bool) {
	var found string
	count, receipts := 0, 0
	for _, line := range strings.Split(out, "\n") {
		fs := strings.Fields(line)
		if len(fs) == 0 || fs[0] != "ok" {
			continue
		}
		receipts++
		for _, f := range fs[1:] {
			if k, v, ok := strings.Cut(f, "="); ok && k == key {
				found = v
				count++
			}
		}
	}
	return found, receipts == 1 && count == 1
}

func limitReceipt(out, key, value string) bool {
	got, ok := limitReceiptValue(out, key)
	return ok && got == value
}

func scriptSetLimit(dir, mac, down, up, targetUp string, wantDown, wantUp, blocked bool, expected map[string]any) actionResp {
	prev, _, err := rulesStore.limitDeviceAndSlot(dir, mac)
	if err != nil {
		return actionResp{Error: "read failed", Status: actionStatusFailed, Detail: err.Error()}
	}
	if !(limitWrite{expected: expected}).matches(prev) {
		return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: errLimitChanged.Error()}
	}
	if _, err := readAppOwners(dir); err != nil {
		return appOwnerConflict()
	}
	rc, out := runBin(dir, "apply_device_rule.sh", "limit", mac, down, up, targetUp)
	rulesStore.Invalidate(dir)
	if rc != 0 {
		return scriptLimitError(dir, rc, out)
	}
	if limitReceipt(out, "partial_tc_fail", "uplink") || limitReceipt(out, "limit_apply_mode", "down_only") {
		blocked = true
		up = "0"
	}
	verified := limitReceipt(out, "limit_verified", "1")
	pending := limitReceipt(out, "limit_pending_sync", "1")
	ok, why := true, ""
	path, parseErr := readScriptLimitPath(out)
	if parseErr != nil {
		ok, why = false, parseErr.Error()
	} else if path.mode != "" && (pending || (path.mode == "full_police" && (blocked || !wantUp)) || path.mode == "full" && wantUp && !blocked && path.ifb <= 0) {
		ok, why = false, "限速回执模式与目标冲突"
	} else if !pending {
		ok, why = verifyDeviceLimitApplied(dir, mac, down, up, path)
	}
	if !pending && why != "" && !verified {
		ok = false
	}
	if blocked && !wantDown {
		ok, why = false, "单上行请求未生效"
	}
	intent := scriptLimitIntent{path: path, mid: scriptLimitSlot(out, prev), down: down, up: up, enabled: true, pending: pending}
	if blocked {
		intent.target = targetUp
	}
	if ok {
		if err := checkScriptLimitStored(dir, mac, intent); err != nil {
			ok, why = false, err.Error()
		}
	}
	if !ok {
		r := actionResp{Error: "verify failed", Status: actionStatusPartial,
			Detail: "shell apply reported success but kernel readback disagrees: " + why,
			Steps:  map[string]string{"down": actionStepFailed, "up": actionStepFailed}}
		return repairScriptLimit(dir, mac, prev, intent, r)
	}
	if pending {
		return ruleSetOKResp(nativeLimitPresetDetail, wantDown, wantUp, blocked)
	}
	r := ruleSetOKResp(nativeLimitAppliedDetail, wantDown, wantUp, blocked).withStep("readback", actionStepVerified)
	if limitReceipt(out, "app_limits_pending", "1") {
		r = r.withStep("app_limits", actionStepPending)
	}
	return r
}

func scriptClearLimit(dir, mac string) actionResp {
	if _, err := readAppOwners(dir); err != nil {
		return appOwnerConflict()
	}
	// 脚本可能移除 mark_id，必须在写入前记录旧队列的身份。
	target := captureClearTarget(dir, mac)
	if target.iface != "" && target.mid > 0 {
		if _, err := readLimitLiveDevices(dir, target.iface, time.Now()); err != nil && !os.IsNotExist(err) {
			return limitSnapshotConflict()
		}
	}
	prev, _, err := rulesStore.limitDeviceAndSlot(dir, mac)
	if err != nil {
		return actionResp{Error: "read failed", Status: actionStatusFailed, Detail: err.Error()}
	}
	rc, out := runBin(dir, "apply_device_rule.sh", "clear", mac)
	rulesStore.Invalidate(dir)
	if rc != 0 {
		return scriptLimitError(dir, rc, out)
	}
	intent := scriptLimitIntent{mid: scriptLimitSlot(out, prev)}
	r := checkClearedLimit(dir, mac, target, limitNativeResult{})
	verified := limitReceipt(out, "limit_verified", "1")
	if r.OK && !verified && (r.Steps[limitStepDown] == actionStepUnknown || r.Steps[limitStepUp] == actionStepUnknown) {
		r.OK = false
		r.Error, r.Status = "verify failed", actionStatusPartial
	}
	if r.OK && (verified || len(prev) > 0) {
		if err := checkScriptLimitStored(dir, mac, intent); err != nil {
			r = actionResp{Error: "verify failed", Detail: err.Error(), Status: actionStatusPartial}
		} else if !verified && (target.iface == "" || target.mid < 1 || target.mid > 99) {
			r = r.withStep(limitStepDown, actionStepNotApplicable).withStep(limitStepUp, actionStepNotApplicable)
		} else {
			r.Detail = "limit cleared"
			r = r.withStep(limitStepDown, actionStepVerified).withStep(limitStepUp, actionStepVerified)
		}
	}
	if !r.OK {
		return repairScriptLimit(dir, mac, prev, intent, r)
	}
	if limitReceipt(out, "app_limits_pending", "1") {
		r = r.withStep("app_limits", actionStepPending)
	}
	return r
}

func checkScriptLimitStored(dir, mac string, want scriptLimitIntent) error {
	dm, _, err := rulesStore.limitDeviceAndSlot(dir, mac)
	if err != nil {
		return err
	}
	return want.mismatch(dm)
}
