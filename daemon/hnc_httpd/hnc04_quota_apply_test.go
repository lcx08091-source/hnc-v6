package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// HNC-04: 触发(超额) ≠ 目标(effectiveRule) ≠ 下发(apply) ≠ 核验(读回)。
// 视图字段全部由真实 tick + 注入的 apply 替身驱动, 不直接改视图字段。

func hnc04View(t *testing.T, c *limitCtl, mac string) (map[string]interface{}, map[string]interface{}) {
	t.Helper()
	rows := []map[string]interface{}{{"mac": mac}}
	c.annotateDevices(rows)
	eff, _ := rows[0]["effective"].(map[string]interface{})
	q, _ := rows[0]["quota"].(map[string]interface{})
	return eff, q
}

// hnc04WriteRulesPending 写 rules.json, 并给指定设备带上 limit_pending_sync 标记
// (动作层离线预设: 配置已写入, 内核尚未挂接)。
func hnc04WriteRulesPending(t *testing.T, f *ctlFixture, mac string, pending bool) {
	t.Helper()
	devs := map[string]interface{}{}
	bl := []string{}
	for m, r := range f.rules {
		d := map[string]interface{}{"limit_enabled": r.DownKbit > 0 || r.UpKbit > 0,
			"down_mbps": float64(r.DownKbit) / 1000, "up_mbps": float64(r.UpKbit) / 1000, "mark_id": 5}
		if m == mac && pending {
			d["limit_pending_sync"] = true
		}
		devs[m] = d
		if r.Blocked {
			bl = append(bl, m)
		}
	}
	b, _ := json.Marshal(map[string]interface{}{"devices": devs, "blacklist": bl})
	if err := os.WriteFile(filepath.Join(f.dir, "data", "rules.json"), b, 0o644); err != nil {
		t.Fatalf("write rules: %v", err)
	}
}

// HNC-04-1: 注入 c.apply 失败 → 超额仍为真、applied 不为真、错误可见; 下一轮成功后清除错误。
func TestHNC04QuotaApplyFailureNotApplied(t *testing.T) {
	f := scheduledFixture(t)
	g := int64(bytesPerGB)
	f.rules[tMAC] = limitRule{DownKbit: 10000}
	f.writeRules()
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "block"}); !r.OK {
		t.Fatalf("quota_set: %+v", r)
	}
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	f.tickExpect(at(29, 10, 0), 0, "baseline")
	f.writeDevices(map[string][2]int64{tMAC: {g + g/10, 0}}) // 1.1GB > 1GB

	f.c.apply = func(mac string, from, to limitRule) applyResult {
		f.calls = append(f.calls, mac)
		return applyResult{Status: actionStatusFailed, Err: errors.New("injected apply failure")}
	}
	f.tickExpect(at(29, 10, 1), 1, "超额 → 尝试下发")

	eff, q := hnc04View(t, f.c, tMAC)
	if q["state"] != "exceeded" || q["triggered"] != true {
		t.Fatalf("超额仍应为真: %+v", q)
	}
	if q["applied"] != false || eff["applied"] != false {
		t.Fatalf("落地失败时 applied 不得为真: q=%+v eff=%+v", q, eff)
	}
	if eff["apply_state"] != actionStatusFailed || q["apply_state"] != actionStatusFailed {
		t.Fatalf("apply_state 应为 failed: q=%+v eff=%+v", q, eff)
	}
	if s, _ := eff["apply_error"].(string); !strings.Contains(s, "injected apply failure") {
		t.Fatalf("错误必须可见: %+v", eff)
	}
	if f.rules[tMAC].Blocked {
		t.Fatalf("失败时不得把目标当成已落地: %+v", f.rules[tMAC])
	}
	if st := f.c.st.Devices[tMAC]; st == nil || st.RetryCount != 1 || st.LastDesired != (limitRule{DownKbit: 10000}) {
		t.Fatalf("失败后不得刷新 LastDesired: %+v", st)
	}

	// 退避: 30s 内不重试
	f.tickExpect(at(29, 10, 1).Add(10*time.Second), 0, "退避期内不重试")

	// 下一轮成功 → 错误清除, applied/verified 为真
	f.c.apply = func(mac string, from, to limitRule) applyResult {
		f.calls = append(f.calls, mac)
		f.rules[mac] = to
		f.writeRules()
		return applyResult{Status: actionStatusVerified, Steps: map[string]string{"v4_block": actionStepVerified}}
	}
	f.tickExpect(at(29, 10, 2), 1, "退避结束 → 重试成功")
	eff, q = hnc04View(t, f.c, tMAC)
	if _, has := eff["apply_error"]; has {
		t.Fatalf("成功后必须清除错误: %+v", eff)
	}
	if q["applied"] != true || eff["applied"] != true || eff["verified"] != true {
		t.Fatalf("成功后 applied/verified 应为真: q=%+v eff=%+v", q, eff)
	}
	if !f.rules[tMAC].Blocked {
		t.Fatalf("目标应已落地: %+v", f.rules[tMAC])
	}
}

// HNC-04-2: 离线限速待同步, 上线后只补挂一次。
func TestHNC04OfflinePendingThenOnlineOnce(t *testing.T) {
	f := newFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000}
	f.writeRules()
	os.WriteFile(filepath.Join(f.dir, "data", "devices.json"), []byte(`{}`), 0o644)
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"22:00","end":"07:00","down_mbps":2}]`}); !r.OK {
		t.Fatalf("schedule_set: %+v", r)
	}
	f.tickExpect(at(28, 22, 0), 0, "离线: 限速待同步, 不下发")
	eff, _ := hnc04View(t, f.c, tMAC)
	if eff["apply_state"] != actionStatusPendingSync || eff["applied"] != false || eff["pending_sync"] != true {
		t.Fatalf("离线应报待同步且未生效: %+v", eff)
	}
	if _, has := eff["apply_error"]; has {
		t.Fatalf("待同步不是错误: %+v", eff)
	}
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	f.tickExpect(at(28, 22, 1), 1, "上线 → 补挂一次")
	f.tickExpect(at(28, 22, 2), 0, "已生效, 不重复下发")
	eff, _ = hnc04View(t, f.c, tMAC)
	if eff["applied"] != true || eff["apply_state"] != actionStatusApplied {
		t.Fatalf("上线后应已生效: %+v", eff)
	}
}

// HNC-04-2: 动作层只存了离线预设(limit_pending_sync=true)时, 配置值虽已等于目标也不能算已生效。
func TestHNC04PendingPresetInConfigNotCountedApplied(t *testing.T) {
	f := scheduledFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000}
	f.writeRules()
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"22:00","end":"07:00","down_mbps":2}]`}); !r.OK {
		t.Fatalf("schedule_set: %+v", r)
	}
	f.c.apply = func(mac string, from, to limitRule) applyResult {
		f.calls = append(f.calls, mac)
		f.rules[mac] = to
		hnc04WriteRulesPending(t, f, mac, true)
		return applyResult{Status: actionStatusPendingSync, Steps: map[string]string{"down": actionStepPending}}
	}
	f.tickExpect(at(28, 22, 0), 1, "进入时段 → 存预设")
	eff, _ := hnc04View(t, f.c, tMAC)
	if eff["apply_state"] != actionStatusPendingSync || eff["applied"] != false || eff["pending_sync"] != true {
		t.Fatalf("预设待同步不得算已生效: %+v", eff)
	}
	// 下一轮配置值已等于目标, 但仍是待同步预设 → 不能翻成 applied
	f.tickExpect(at(28, 22, 0).Add(10*time.Second), 0, "待同步 30s 内不重复写")
	eff, _ = hnc04View(t, f.c, tMAC)
	if eff["apply_state"] != actionStatusPendingSync || eff["applied"] != false {
		t.Fatalf("配置已等于目标但仍是预设时不得算已生效: %+v", eff)
	}
	// 同步机制补挂后清掉标记: 策略层不再重复写, 结论转为已下发
	hnc04WriteRulesPending(t, f, tMAC, false)
	f.tickExpect(at(28, 22, 1), 0, "预设已补挂, 策略层不重复写")
	eff, _ = hnc04View(t, f.c, tMAC)
	if eff["applied"] != true || eff["apply_state"] != actionStatusApplied || eff["pending_sync"] != false {
		t.Fatalf("补挂后应已生效: %+v", eff)
	}
}

// HNC-04: 部分生效(上行不支持)不得算已生效, 且必须可见。
func TestHNC04PartialNotCountedAsApplied(t *testing.T) {
	f := newFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000, UpKbit: 5000}
	f.writeRules()
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"22:00","end":"07:00","down_mbps":2,"up_mbps":1}]`}); !r.OK {
		t.Fatalf("schedule_set: %+v", r)
	}
	f.c.apply = func(mac string, from, to limitRule) applyResult {
		f.calls = append(f.calls, mac)
		return applyResult{
			Status: actionStatusPartial,
			Steps:  map[string]string{"down": actionStepApplied, "up": actionStepUnsupported},
			Err:    errors.New("rule_set: partial (down=applied,up=unsupported)"),
		}
	}
	f.tickExpect(at(28, 22, 0), 1, "进入时段 → 部分生效")
	eff, _ := hnc04View(t, f.c, tMAC)
	if eff["apply_state"] != actionStatusPartial || eff["applied"] != false {
		t.Fatalf("部分生效不得算已生效: %+v", eff)
	}
	if s, _ := eff["apply_error"].(string); !strings.Contains(s, "partial") {
		t.Fatalf("部分生效原因必须可见: %+v", eff)
	}
	if st := f.c.st.Devices[tMAC]; st == nil || st.RetryCount != 1 {
		t.Fatalf("部分生效应计入失败重试: %+v", st)
	}
}

// HNC-04: 失败重试有上限和退避, 达到上限后退到慢速探测(不永久放弃策略)。
func TestHNC04RetryBackoffHasCap(t *testing.T) {
	f := scheduledFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000}
	f.writeRules()
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"22:00","end":"07:00","down_mbps":2}]`}); !r.OK {
		t.Fatalf("schedule_set: %+v", r)
	}
	f.c.apply = func(mac string, from, to limitRule) applyResult {
		f.calls = append(f.calls, mac)
		return applyResult{Status: actionStatusFailed, Err: errors.New("boom")}
	}
	now := at(28, 22, 0)
	f.tickExpect(now, 1, "首次下发失败")
	// 首次 + 4 次退避重试 = limitApplyMaxRetries 次快速尝试, 之后进入慢速探测
	for i := 1; i < limitApplyMaxRetries; i++ {
		now = now.Add(applyRetryDelay(i))
		f.tickExpect(now, 1, "退避后重试")
	}
	if st := f.c.st.Devices[tMAC]; st == nil || st.RetryCount != limitApplyMaxRetries {
		t.Fatalf("重试次数应停在快速上限: %+v", st)
	}
	f.tickExpect(now.Add(5*time.Minute), 0, "达到快速重试上限后 15 分钟内不重试")
	f.tickExpect(now.Add(limitApplyRetryMax), 1, "15 分钟慢速探测仍会继续")
}

// HNC-03/04: 自动策略必须消费动作层的结构化结论, 不能只看 ok; 顺序也要保持。
func TestHNC04ApplyViaActionsConsumesStructured(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "data"), 0o755)
	os.MkdirAll(filepath.Join(dir, "run"), 0o755)
	c := newLimitCtl(dir, nil)

	var order []string
	resp := map[string]actionResp{}
	mk := func(name string) func(string, map[string]string) actionResp {
		return func(string, map[string]string) actionResp {
			order = append(order, name)
			return resp[name]
		}
	}
	saveSet, saveClear, saveAdd, saveDel := limitActRuleSet, limitActRuleClear, limitActBLAdd, limitActBLDel
	limitActRuleSet, limitActRuleClear, limitActBLAdd, limitActBLDel = mk("rule_set"), mk("rule_clear"), mk("bl_add"), mk("bl_del")
	defer func() {
		limitActRuleSet, limitActRuleClear, limitActBLAdd, limitActBLDel = saveSet, saveClear, saveAdd, saveDel
	}()

	// 1) ok=true 但只完成一部分 → partial + 错误, 不能当成功
	order = nil
	resp["rule_set"] = actionResp{OK: true, Status: actionStatusPartial,
		Steps: map[string]string{"down": actionStepApplied, "up": actionStepUnsupported}}
	out := c.applyViaActions(tMAC, limitRule{DownKbit: 10000}, limitRule{DownKbit: 2000, UpKbit: 1000})
	if out.Status != actionStatusPartial || out.Err == nil {
		t.Fatalf("部分生效必须带错误: %+v", out)
	}
	if out.Steps["limit"] != actionStatusPartial || out.Steps["up"] != actionStepUnsupported {
		t.Fatalf("步骤应保留方向细节: %+v", out.Steps)
	}

	// 2) 离线预设 → pending_sync, 不是错误
	order = nil
	resp["rule_set"] = actionResp{OK: true, Status: actionStatusPendingSync,
		Steps: map[string]string{"down": actionStepPending}}
	out = c.applyViaActions(tMAC, limitRule{DownKbit: 10000}, limitRule{DownKbit: 2000})
	if out.Status != actionStatusPendingSync || out.Err != nil {
		t.Fatalf("待同步不应是错误: %+v", out)
	}

	// 3) 不支持 → unsupported + 错误
	order = nil
	resp["rule_set"] = actionResp{OK: false, Error: "unsupported", Detail: "uplink unsupported on this ROM",
		Status: actionStatusUnsupported, Steps: map[string]string{"up": actionStepUnsupported}}
	out = c.applyViaActions(tMAC, limitRule{DownKbit: 10000}, limitRule{UpKbit: 1000})
	if out.Status != actionStatusUnsupported || out.Err == nil {
		t.Fatalf("不支持必须报错: %+v", out)
	}

	// 4) 要封: 先封再改速; 全部成功取最差结论
	order = nil
	resp["bl_add"] = actionResp{OK: true, Status: actionStatusVerified, Steps: map[string]string{"v4_block": actionStepVerified}}
	resp["rule_set"] = actionResp{OK: true, Status: actionStatusApplied, Steps: map[string]string{"down": actionStepApplied}}
	out = c.applyViaActions(tMAC, limitRule{DownKbit: 10000}, limitRule{DownKbit: 2000, Blocked: true})
	if strings.Join(order, ",") != "bl_add,rule_set" {
		t.Fatalf("封锁必须先于改速: %v", order)
	}
	if out.Status != actionStatusApplied || out.Err != nil {
		t.Fatalf("一侧已核验一侧仅下发时应取最差结论: %+v", out)
	}

	// 5) 封锁失败 → 不再改速
	order = nil
	resp["bl_add"] = actionResp{OK: false, Error: "apply failed", Detail: "boom", Status: actionStatusFailed}
	out = c.applyViaActions(tMAC, limitRule{}, limitRule{Blocked: true})
	if out.Status != actionStatusFailed || out.Err == nil {
		t.Fatalf("封锁失败必须报错: %+v", out)
	}
	if strings.Join(order, ",") != "bl_add" {
		t.Fatalf("封锁失败后不得继续改速: %v", order)
	}

	// 6) 要解封: 先改速再解封。成功替身也提供改速后的配置，供解封前读取。
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"`+tMAC+`":{"limit_enabled":true,"down_mbps":2}},"blacklist":["`+tMAC+`"]}`)
	order = nil
	resp["rule_set"] = actionResp{OK: true, Status: actionStatusApplied}
	resp["bl_del"] = actionResp{OK: true, Status: actionStatusVerified}
	out = c.applyViaActions(tMAC, limitRule{DownKbit: 10000, Blocked: true}, limitRule{DownKbit: 2000})
	if strings.Join(order, ",") != "rule_set,bl_del" {
		t.Fatalf("解封必须晚于改速: %v", order)
	}
	if out.Status != actionStatusApplied || out.Err != nil {
		t.Fatalf("解封链全部成功: %+v", out)
	}

	// 7) 已等于目标: 不重复写
	order = nil
	out = c.applyViaActions(tMAC, limitRule{DownKbit: 10000, UpKbit: 5000}, limitRule{DownKbit: 10000, UpKbit: 5000})
	if len(order) != 0 || out.Status != actionStatusApplied || out.Err != nil {
		t.Fatalf("幂等情况不得重复写: %v %+v", order, out)
	}
}
