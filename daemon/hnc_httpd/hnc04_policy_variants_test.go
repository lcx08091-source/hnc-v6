package main

import "testing"

// hnc04_policy_variants_test.go — HNC-04-2 补测:
// 只封锁 / 只限速 / 策略到期 / 手动覆盖 / 重启后的基线恢复。

// HNC-04-2: 超额只封锁 → 只动黑名单, 限速字段保持手动基线。
func TestHNC04QuotaBlockOnlyKeepsBaseRates(t *testing.T) {
	f := newFixture(t)
	g := int64(bytesPerGB)
	f.rules[tMAC] = limitRule{DownKbit: 10000, UpKbit: 5000}
	f.writeRules()
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "block"}); !r.OK {
		t.Fatalf("quota_set: %+v", r)
	}
	f.tickExpect(at(29, 10, 0), 0, "基线")

	var got limitRule
	f.c.apply = func(mac string, from, to limitRule) applyResult {
		f.calls = append(f.calls, mac)
		got = to
		f.rules[mac] = to
		f.writeRules()
		return applyResult{Status: actionStatusApplied}
	}
	f.writeDevices(map[string][2]int64{tMAC: {g + g/10, 0}})
	f.tickExpect(at(29, 10, 1), 1, "超额 → 只封锁")

	if !got.Blocked || got.DownKbit != 10000 || got.UpKbit != 5000 {
		t.Fatalf("只封锁不得改动限速字段: %+v", got)
	}
	eff, q := hnc04View(t, f.c, tMAC)
	if eff["blocked"] != true || eff["reason"] != "quota" {
		t.Fatalf("视图应显示配额封锁: %+v", eff)
	}
	if q["triggered"] != true || q["applied"] != true {
		t.Fatalf("触发且已落地: %+v", q)
	}
}

// HNC-04-2: 超额只限速 → 取更严的限速, 绝不拉黑。
func TestHNC04QuotaThrottleOnlyNeverBlocks(t *testing.T) {
	f := newFixture(t)
	g := int64(bytesPerGB)
	f.rules[tMAC] = limitRule{DownKbit: 10000, UpKbit: 5000}
	f.writeRules()
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "throttle",
		"throttle_mbps": "2", "throttle_up_mbps": "1"}); !r.OK {
		t.Fatalf("quota_set: %+v", r)
	}
	f.tickExpect(at(29, 10, 0), 0, "基线")

	var got limitRule
	f.c.apply = func(mac string, from, to limitRule) applyResult {
		f.calls = append(f.calls, mac)
		got = to
		f.rules[mac] = to
		f.writeRules()
		return applyResult{Status: actionStatusApplied}
	}
	f.writeDevices(map[string][2]int64{tMAC: {g + g/10, 0}})
	f.tickExpect(at(29, 10, 1), 1, "超额 → 只限速")

	if got.Blocked {
		t.Fatalf("只限速不得拉黑: %+v", got)
	}
	if got.DownKbit != 2000 || got.UpKbit != 1000 {
		t.Fatalf("应取更严的限速(2/1 Mbps): %+v", got)
	}
	if f.rules[tMAC].Blocked {
		t.Fatalf("配置不得出现黑名单: %+v", f.rules[tMAC])
	}
}

// HNC-04-2: 策略到期 —— 时段结束必须恢复手动基线。
func TestHNC04ScheduleWindowEndRestoresManualBaseline(t *testing.T) {
	f := scheduledFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000}
	f.writeRules()
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC,
		"windows": `[{"start":"22:00","end":"07:00","down_mbps":2}]`}); !r.OK {
		t.Fatalf("schedule_set: %+v", r)
	}
	f.tickExpect(at(28, 22, 0), 1, "进入时段")
	if f.rules[tMAC].DownKbit != 2000 {
		t.Fatalf("时段内应下发 2Mbps: %+v", f.rules[tMAC])
	}
	f.tickExpect(at(29, 7, 0), 1, "时段结束 → 恢复手动基线")
	if f.rules[tMAC] != (limitRule{DownKbit: 10000}) {
		t.Fatalf("策略到期后必须恢复手动基线 10Mbps: %+v", f.rules[tMAC])
	}
}

// HNC-04-2: 策略被清除(撤销/到期) —— 下一轮必须解除封锁并恢复基线。
func TestHNC04QuotaClearedRestoresManualBaseline(t *testing.T) {
	f := newFixture(t)
	g := int64(bytesPerGB)
	f.rules[tMAC] = limitRule{DownKbit: 10000}
	f.writeRules()
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "block"}); !r.OK {
		t.Fatalf("quota_set: %+v", r)
	}
	f.tickExpect(at(29, 10, 0), 0, "基线")
	f.writeDevices(map[string][2]int64{tMAC: {g + g/10, 0}})
	f.tickExpect(at(29, 10, 1), 1, "超额 → 封锁")
	if !f.rules[tMAC].Blocked {
		t.Fatalf("超额后应已封锁: %+v", f.rules[tMAC])
	}
	if r := f.c.actionQuotaClear(map[string]string{"mac": tMAC}); !r.OK {
		t.Fatalf("quota_clear: %+v", r)
	}
	f.tickExpect(at(29, 10, 2), 1, "策略清除 → 恢复基线")
	if f.rules[tMAC].Blocked || f.rules[tMAC].DownKbit != 10000 {
		t.Fatalf("策略清除后必须解除封锁并回到 10Mbps: %+v", f.rules[tMAC])
	}
}

// HNC-04-2: 手动覆盖 —— 外部手动改动被采纳为新基线, 策略到期后回到新基线而不是旧基线。
func TestHNC04ManualOverrideAdoptedAsNewBaseline(t *testing.T) {
	f := scheduledFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000}
	f.writeRules()
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC,
		"windows": `[{"start":"22:00","end":"07:00","down_mbps":2}]`}); !r.OK {
		t.Fatalf("schedule_set: %+v", r)
	}
	f.tickExpect(at(28, 22, 0), 1, "进入时段")

	// 用户在时段内手动改限速(外部 rule_set): 必须被采纳为新基线
	f.rules[tMAC] = limitRule{DownKbit: 5000}
	f.writeRules()
	f.c.Poke()
	f.tickExpect(at(28, 22, 1), 1, "时段内手动改动 → 仍按时段下发")
	if f.rules[tMAC].DownKbit != 2000 {
		t.Fatalf("时段内应以时段为准: %+v", f.rules[tMAC])
	}

	// 时段结束后必须回到「新的手动基线」5000, 而不是旧基线 10000
	f.tickExpect(at(29, 7, 0), 1, "时段结束 → 恢复新的手动基线")
	if f.rules[tMAC] != (limitRule{DownKbit: 5000}) {
		t.Fatalf("手动覆盖必须成为新基线: %+v", f.rules[tMAC])
	}
}

// HNC-04-2: 手动封锁优先于配额/时段, 且封锁期间不改限速字段。
func TestHNC04ManualBlockWinsOverSchedule(t *testing.T) {
	f := newFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000, Blocked: true}
	f.writeRules()
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC,
		"windows": `[{"start":"22:00","end":"07:00","down_mbps":2}]`}); !r.OK {
		t.Fatalf("schedule_set: %+v", r)
	}
	f.tickExpect(at(28, 22, 0), 0, "手动封锁优先 → 不重复下发")
	if !f.rules[tMAC].Blocked || f.rules[tMAC].DownKbit != 10000 {
		t.Fatalf("手动封锁期间不得改动限速: %+v", f.rules[tMAC])
	}
	eff, _ := hnc04View(t, f.c, tMAC)
	if eff["reason"] != "block" || eff["blocked"] != true {
		t.Fatalf("视图应显示手动封锁: %+v", eff)
	}
}

// HNC-04-2: 重启后的基线恢复 —— 新控制器只能从磁盘恢复,
// 不得把策略下发值当成手动基线。
func TestHNC04RestartKeepsManualBaseline(t *testing.T) {
	f := scheduledFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000}
	f.writeRules()
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC,
		"windows": `[{"start":"22:00","end":"07:00","down_mbps":2}]`}); !r.OK {
		t.Fatalf("schedule_set: %+v", r)
	}
	f.tickExpect(at(28, 22, 0), 1, "进入时段")
	if f.rules[tMAC].DownKbit != 2000 {
		t.Fatalf("时段内应下发 2Mbps: %+v", f.rules[tMAC])
	}

	// 模拟进程重启: 新控制器只从磁盘(策略 + 状态文件 + rules.json)恢复
	f.newCtl()
	f.tickExpect(at(28, 23, 0), 0, "重启后时段内目标已满足, 不重复写")
	if f.rules[tMAC].DownKbit != 2000 {
		t.Fatalf("重启后时段内仍应是 2Mbps: %+v", f.rules[tMAC])
	}

	f.tickExpect(at(29, 7, 0), 1, "时段结束 → 必须恢复重启前的手动基线")
	if f.rules[tMAC] != (limitRule{DownKbit: 10000}) {
		t.Fatalf("重启后不得把策略值当成手动基线: %+v", f.rules[tMAC])
	}
}
