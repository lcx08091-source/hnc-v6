package main

import (
	"fmt"
	"strings"
)

func nativeLimitFailure(res limitNativeResult) actionResp {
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
	switch {
	case isTC(11) || isTC(12) || strings.Contains(out, "TC_ACTION_BUSY=1"):
		r.Error = "tc_busy"
		r.Detail = "流量控制队列正在更新，限速操作未完成。请稍后重试。"
	case isTC(13):
		r.Error = "conflict"
	case rc == 124 || isTC(14) || strings.Contains(out, "partial_json_fail=") || strings.Contains(out, "limit_repair_pending=1"):
		r.Error, r.Status = "partial", actionStatusPartial
	case isTC(66) || strings.Contains(out, "uplink shaping unsupported"):
		r.Error, r.Status = "unsupported", actionStatusUnsupported
		r = r.withStep(limitStepUp, actionStepUnsupported)
	}
	return r
}

// 脚本持久化后读回出现分歧，仅撤销仍与该请求相符的限速字段。
// 保留其它规则、后来写入的用户意图和 mark_id，供完整恢复定位残留。
func repairScriptLimit(dir, mac string, before map[string]any, down, up string, enabled bool, r actionResp) actionResp {
	if err := markLimitRepair(dir); err != nil {
		r.Detail += "; 恢复标记失败: " + err.Error()
	}
	err := rulesStore.Mutate(dir, func(root map[string]any) error {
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
		for _, key := range []string{"limit_enabled", "down_mbps", "up_mbps", "limit_target_up_mbps", "limit_pending_sync"} {
			if old, ok := before[key]; ok {
				dm[key] = old
			} else {
				delete(dm, key)
			}
		}
		return nil
	})
	if err != nil {
		r.Detail += "; 撤销限速配置失败: " + err.Error()
	}
	return r
}

func scriptSetLimit(dir, mac, down, up, targetUp string, wantDown, wantUp, blocked bool, expected map[string]any) actionResp {
	prev, _, err := rulesStore.GetDeviceMap(dir, mac)
	if err != nil {
		return actionResp{Error: "read failed", Status: actionStatusFailed, Detail: err.Error()}
	}
	if !(limitWrite{expected: expected}).matches(prev) {
		return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: errLimitChanged.Error()}
	}
	rc, out := runBin(dir, "apply_device_rule.sh", "limit", mac, down, up, targetUp)
	rulesStore.Invalidate(dir)
	if rc != 0 {
		r := limitScriptFailure(rc, out, nil)
		if r.Status == actionStatusPartial || rc < 0 {
			if err := markLimitRepair(dir); err != nil {
				r.Detail += "; " + err.Error()
			}
		}
		return r
	}
	if strings.Contains(out, "partial_tc_fail=uplink") || strings.Contains(out, "limit_apply_mode=down_only") {
		blocked = true
		up = "0"
	}
	verified := strings.Contains(out, "limit_verified=1")
	pending := strings.Contains(out, "limit_pending_sync=1")
	ok, why := true, ""
	if !pending {
		ok, why = verifyDeviceLimitApplied(dir, mac, down, up)
	}
	if !pending && why != "" && strings.Contains(out, "limit_verified=0") {
		ok = false
	}
	if blocked && !wantDown {
		ok, why = false, "单上行请求未生效"
	}
	if ok && (pending || verified || useNativeDataplane(dir)) {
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
	r := ruleSetOKResp(nativeLimitAppliedDetail, wantDown, wantUp, blocked)
	if why != "" && !verified {
		r = r.withStep("readback", actionStepUnknown)
		r.Detail += "; " + why
	}
	return r
}

func scriptClearLimit(dir, mac string) actionResp {
	// 脚本可能移除 mark_id，必须在写入前记录旧队列的身份。
	target := captureClearTarget(dir, mac)
	prev, _, err := rulesStore.GetDeviceMap(dir, mac)
	if err != nil {
		return actionResp{Error: "read failed", Status: actionStatusFailed, Detail: err.Error()}
	}
	rc, out := runBin(dir, "apply_device_rule.sh", "clear", mac)
	rulesStore.Invalidate(dir)
	if rc != 0 {
		r := limitScriptFailure(rc, out, nil)
		if r.Status == actionStatusPartial || rc < 0 {
			if err := markLimitRepair(dir); err != nil {
				r.Detail += "; " + err.Error()
			}
		}
		return r
	}
	r := checkClearedLimit(dir, mac, target, limitNativeResult{})
	if r.OK && strings.Contains(out, "limit_verified=0") && (r.Steps[limitStepDown] == actionStepUnknown || r.Steps[limitStepUp] == actionStepUnknown) {
		r.OK = false
		r.Error, r.Status = "verify failed", actionStatusPartial
	}
	if r.OK && strings.Contains(out, "limit_verified=1") {
		if err := checkScriptLimitStored(dir, mac, "0", "0", "0", false, false); err != nil {
			r = actionResp{Error: "verify failed", Detail: err.Error(), Status: actionStatusPartial}
		} else {
			r.Detail = "limit cleared"
			r = r.withStep(limitStepDown, actionStepVerified).withStep(limitStepUp, actionStepVerified)
		}
	}
	if !r.OK {
		return repairScriptLimit(dir, mac, prev, "0", "0", false, r)
	}
	return r
}

func checkScriptLimitStored(dir, mac, down, up, target string, enabled, pending bool) error {
	dm, found, err := rulesStore.GetDeviceMap(dir, mac)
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
