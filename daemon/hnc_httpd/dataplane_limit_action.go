package main

import (
	"fmt"
	"os"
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
		}
	}
	return r
}

// 脚本持久化后读回出现分歧，仅撤销仍与该请求相符的限速字段。
// 保留其它规则、后来写入的用户意图和 mark_id，供完整恢复定位残留。
func repairScriptLimit(dir, mac string, before map[string]any, down, up string, enabled bool, r actionResp) actionResp {
	unlock, err := acquireNativeDataplaneLock(dir, "limit_recheck")
	if err == nil {
		defer unlock()
		err = rulesStore.Mutate(dir, func(root map[string]any) error {
			dm, found := getOrEnsureDeviceEntryLocked(root, mac, false)
			if !found {
				return nil
			}
			if anyToRuleBool(dm["limit_enabled"]) != enabled {
				return nil
			}
			if anyToRuleInt(before["mark_id"]) > 0 && anyToRuleInt(dm["mark_id"]) != anyToRuleInt(before["mark_id"]) {
				return errLimitChanged
			}
			for field, v := range map[string]string{"down_mbps": down, "up_mbps": up} {
				old, err := mbpsStrToBytesPerSec(anyToRuleString(dm[field]))
				want, e := mbpsStrToBytesPerSec(v)
				if err != nil || e != nil || old != want {
					return nil
				}
			}
			// 先记录受影响的槽位，再回写原配置。规则未启用时普通重放不会清掉残留队列。
			if _, err := beginLimitRepair(dir, mac, anyToRuleInt(dm["mark_id"])); err != nil {
				return err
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
	}
	if err != nil {
		r.Detail += "; 撤销限速配置失败: " + err.Error()
		r = r.withStep("rollback", actionStepFailed)
	}
	if err := markLimitRepair(dir); err != nil {
		r.Detail += "; 恢复标记失败: " + err.Error()
	}
	return r.withStep("repair", actionStepPending)
}

// 只解析动作脚本独立的 ok 回执行；重复、冲突、子串或其他日志中的字段不能证明生效。
func limitReceipt(out, key, value string) bool {
	count := 0
	for _, line := range strings.Split(out, "\n") {
		fs := strings.Fields(line)
		if len(fs) < 2 || fs[0] != "ok" {
			continue
		}
		for _, f := range fs[1:] {
			if k, v, ok := strings.Cut(f, "="); ok && k == key {
				if v != value {
					return false
				}
				count++
			}
		}
	}
	return count == 1
}

func scriptSetLimit(dir, mac, down, up, targetUp string, wantDown, wantUp, blocked bool, expected map[string]any) actionResp {
	prev, _, err := rulesStore.limitDeviceAndSlot(dir, mac)
	if err != nil {
		return actionResp{Error: "read failed", Status: actionStatusFailed, Detail: err.Error()}
	}
	if !(limitWrite{expected: expected}).matches(prev) {
		return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: errLimitChanged.Error()}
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
	if !pending {
		ok, why = verifyDeviceLimitApplied(dir, mac, down, up)
	}
	if !pending && why != "" && !verified {
		ok = false
	}
	if blocked && !wantDown {
		ok, why = false, "单上行请求未生效"
	}
	if ok {
		wantTarget := "0"
		if blocked {
			wantTarget = targetUp
		}
		if err := checkScriptLimitStored(dir, mac, down, up, wantTarget, true, pending); err != nil {
			ok, why = false, err.Error()
		}
	}
	if !ok {
		r := actionResp{Error: "verify failed", Status: actionStatusPartial,
			Detail: "shell apply reported success but kernel readback disagrees: " + why,
			Steps:  map[string]string{"down": actionStepFailed, "up": actionStepFailed}}
		return repairScriptLimit(dir, mac, prev, down, up, true, r)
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
	r := checkClearedLimit(dir, mac, target, limitNativeResult{})
	verified := limitReceipt(out, "limit_verified", "1")
	if r.OK && !verified && (r.Steps[limitStepDown] == actionStepUnknown || r.Steps[limitStepUp] == actionStepUnknown) {
		r.OK = false
		r.Error, r.Status = "verify failed", actionStatusPartial
	}
	if r.OK && (verified || len(prev) > 0) {
		if err := checkScriptLimitStored(dir, mac, "0", "0", "0", false, false); err != nil {
			r = actionResp{Error: "verify failed", Detail: err.Error(), Status: actionStatusPartial}
		} else if !verified && (target.iface == "" || target.mid < 1 || target.mid > 99) {
			r = r.withStep(limitStepDown, actionStepNotApplicable).withStep(limitStepUp, actionStepNotApplicable)
		} else {
			r.Detail = "limit cleared"
			r = r.withStep(limitStepDown, actionStepVerified).withStep(limitStepUp, actionStepVerified)
		}
	}
	if !r.OK {
		return repairScriptLimit(dir, mac, prev, "0", "0", false, r)
	}
	if limitReceipt(out, "app_limits_pending", "1") {
		r = r.withStep("app_limits", actionStepPending)
	}
	return r
}

func checkScriptLimitStored(dir, mac, down, up, target string, enabled, pending bool) error {
	dm, found, err := rulesStore.limitDeviceAndSlot(dir, mac)
	if err != nil {
		return err
	}
	if !found || anyToRuleBool(dm["limit_enabled"]) != enabled || anyToRuleBool(dm["limit_pending_sync"]) != pending {
		return fmt.Errorf("脚本限速保存状态与请求不一致")
	}
	for key, want := range map[string]string{"down_mbps": down, "up_mbps": up, "limit_target_up_mbps": target} {
		got, e1 := mbpsStrToBytesPerSec(anyToRuleString(dm[key]))
		expected, e2 := mbpsStrToBytesPerSec(want)
		if e1 != nil || e2 != nil || got != expected {
			return fmt.Errorf("脚本限速字段 %s 与请求不一致", key)
		}
	}
	return nil
}
