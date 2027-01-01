package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func policyTransition(t *testing.T) *ctlFixture {
	t.Helper()
	f := policyNight(t, true)
	r := f.c.actionScheduleSet(map[string]string{
		"mac": tMAC, "windows": `[{"start":"22:00","end":"07:00","block":true},{"start":"07:00","end":"08:00","down_mbps":2,"up_mbps":1}]`,
	})
	if !r.OK {
		t.Fatal(r)
	}
	f.tickExpect(at(28, 22, 0), 1, "进入断网时段")
	if !f.rules[tMAC].Blocked {
		t.Fatal("未进入断网")
	}
	return f
}

// 连续两个时段，第一段为断网，第二段为双向限速。在真实 applyViaActions 顺序中
// 注入能力缺失、离线预设或成功，在可安全放行前始终保留原封锁。
func TestPolicyReleaseRequiresBothDirections(t *testing.T) {
	for _, mode := range []string{"partial", "pending", "offline", "inactive", "stale"} {
		t.Run(mode, func(t *testing.T) {
			f := policyTransition(t)
			saveSet, saveUnblock := limitActRuleSet, limitActBLDel
			t.Cleanup(func() { limitActRuleSet, limitActBLDel = saveSet, saveUnblock })
			var ops []string
			ready := false
			limitActRuleSet = func(_ string, p map[string]string) actionResp {
				ops = append(ops, "limit")
				r := f.rules[tMAC]
				r.DownKbit = 2000
				r.UpKbit = 1000
				if !ready && mode == "partial" {
					r.UpKbit = 0
				}
				f.rules[tMAC] = r
				hnc04WriteRulesPending(t, f, tMAC, !ready && mode == "pending")
				if !ready && mode == "pending" {
					return ruleSetOKResp(nativeLimitPresetDetail, true, true, false)
				}
				return ruleSetOKResp("applied", true, true, !ready && mode == "partial")
			}
			limitActBLDel = func(_ string, p map[string]string) actionResp {
				ops = append(ops, "release")
				r := f.rules[tMAC]
				r.Blocked = false
				f.rules[tMAC] = r
				f.writeRules()
				return actionResp{OK: true, Status: actionStatusVerified}
			}
			f.c.apply = f.c.applyViaActions
			switch mode {
			case "offline":
				f.writeDevices(nil)
			case "inactive":
				writeFileT(t, filepath.Join(f.dir, "run", "hnc_state"), "PENDING\n")
			case "stale":
				writeFileT(t, filepath.Join(f.dir, "data", "devices.json"), `{"`+tMAC+`":{"ip":"192.168.43.10","last_seen":1}}`)
			}
			f.tickAt(at(29, 7, 0))
			eff, _ := hnc04View(t, f.c, tMAC)
			if !f.rules[tMAC].Blocked || strings.Contains(strings.Join(ops, ","), "release") {
				t.Fatalf("未完成限速就提前放行 %v %+v", ops, eff)
			}
			if eff["blocked_pending_release"] != true || eff["applied"] != false || eff["blocked"] != false {
				t.Fatalf("必须提示限速尚未完成，仍保持断网 %+v", eff)
			}
			steps, _ := eff["steps"].(map[string]string)
			if steps["block"] != actionStepPending {
				t.Fatalf("缺少待解封步骤 %+v", eff)
			}
			if mode == "partial" {
				if eff["apply_state"] != actionStatusPartial || steps["up"] != actionStepUnsupported {
					t.Fatalf("上行不可用未明示 %+v", eff)
				}
			} else if eff["pending_sync"] != true {
				t.Fatalf("应等待补挂 %+v", eff)
			}
			if mode == "pending" {
				// 首轮已保存预设，再过 1 分钟仍未补挂，不得把配置值相等当成可解封。
				f.tickAt(at(29, 7, 1))
				if !f.rules[tMAC].Blocked {
					t.Fatal("预设未补挂就解封")
				}
				hnc04WriteRulesPending(t, f, tMAC, false)
			}
			ready = true
			f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
			writeFileT(t, filepath.Join(f.dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
			f.tickAt(at(29, 7, 2))
			eff, _ = hnc04View(t, f.c, tMAC)
			if f.rules[tMAC] != (limitRule{DownKbit: 2000, UpKbit: 1000}) || eff["blocked_pending_release"] == true || eff["applied"] != true {
				t.Fatalf("恢复能力后应正确放行 %+v %+v %v", f.rules[tMAC], eff, ops)
			}
			if mode == "pending" && eff["verified"] == true {
				t.Fatalf("仅核实了解封，不能把限速一起标成已核验 %+v", eff)
			}
			want := "limit,release"
			if mode == "partial" {
				want = "limit,limit,release"
			}
			if strings.Join(ops, ",") != want {
				t.Fatalf("重复下发或顺序不符 %v，期望 %s", ops, want)
			}
		})
	}
}

func TestPolicyManualRowShowsPendingAndDegraded(t *testing.T) {
	c := newFixture(t).c
	row := map[string]interface{}{"mac": tMAC, "status": "allowed", "limit_enabled": true, "down_mbps": 2.0, "up_mbps": 0.0, "limit_target_up_mbps": 1.0, "limit_pending_sync": true, "online": false}
	c.annotateDevices([]map[string]interface{}{row})
	eff := row["effective"].(map[string]interface{})
	observed, _ := eff["observed"].(map[string]interface{})
	if eff["pending_sync"] != true || eff["applied"] != false || eff["up_mbps"] != 1.0 || observed["up_mbps"] != 0.0 {
		t.Fatalf("手动离线预设与降级目标不可混淆 %+v", eff)
	}
	delete(row, "limit_pending_sync")
	row["online"] = true
	c.annotateDevices([]map[string]interface{}{row})
	eff = row["effective"].(map[string]interface{})
	if eff["apply_state"] != actionStatusPartial || eff["applied"] != false {
		t.Fatalf("仅下行不能当成功 %+v", eff)
	}
	delete(row, "limit_target_up_mbps")
	c.annotateDevices([]map[string]interface{}{row})
	eff = row["effective"].(map[string]interface{})
	if eff["apply_state"] != "saved" || eff["applied"] != false {
		t.Fatalf("配置存在不等于内核已核验 %+v", eff)
	}
}

func TestPolicyUnreadableRulesReplacesStaleSuccess(t *testing.T) {
	f := policyNight(t, true)
	f.tickExpect(at(28, 22, 0), 1, "进入窗口")
	raw := filepath.Join(f.dir, "data", "rules.json")
	if err := os.WriteFile(raw, []byte(`{"devices":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	f.tickExpect(at(28, 22, 1), 0, "结构异常时暂停写入")
	eff, _ := hnc04View(t, f.c, tMAC)
	if _, ok := eff["observed"]; ok || eff["observation_available"] != false || eff["apply_state"] != "unavailable" || eff["applied"] != false {
		t.Fatalf("规则不可读仍复用旧结果 %+v", eff)
	}
	f.writeRules()
	f.tickExpect(at(28, 22, 2), 0, "恢复后已一致")
	f.tickExpect(at(29, 7, 0), 1, "离开窗口及时恢复")
}

func TestPolicyAnnotateDoesNotReplayStaleResult(t *testing.T) {
	f := policyNight(t, true)
	f.tickExpect(at(28, 22, 0), 1, "进入窗口")
	// 用户正提交另一组配置，策略 tick 尚未重新计算。
	row := map[string]interface{}{"mac": tMAC, "status": "allowed", "online": true, "limit_enabled": true, "down_mbps": 20.0, "up_mbps": 8.0, "limit_pending_sync": true}
	f.c.annotateDevices([]map[string]interface{}{row})
	eff := row["effective"].(map[string]interface{})
	observed, _ := eff["observed"].(map[string]interface{})
	if eff["applied"] != false || eff["pending_sync"] != true || observed["down_mbps"] != 20.0 {
		t.Fatalf("错用了上轮执行结果 %+v", eff)
	}
	old, _ := hnc04View(t, f.c, tMAC)
	if old["applied"] != true {
		t.Fatalf("行内修正污染共享视图 %+v", old)
	}
}

func TestPolicyAlertDoesNotClaimFailedAction(t *testing.T) {
	f := newFixture(t)
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "block"}); !r.OK {
		t.Fatal(r)
	}
	f.c.tick(at(28, 21, 59))
	f.c.apply = func(string, limitRule, limitRule) applyResult { return applyResult{Status: actionStatusFailed} }
	f.writeDevices(map[string][2]int64{tMAC: {2 * bytesPerGB, 0}})
	f.c.tick(at(28, 22, 0))
	b, err := os.ReadFile(filepath.Join(f.dir, "run", "alerts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "已自动断网") || !strings.Contains(string(b), "device_quota") {
		t.Fatalf("尚未执行成功时告警不应宣称已断网 %s", b)
	}
}

func TestPolicyOutcomeNeedsRuleSnapshot(t *testing.T) {
	f := policyNight(t, true)
	f.tickExpect(at(28, 22, 0), 1, "进入窗口")
	// 设备行来自可用的设备快照，但本次请求读 rules.json 失败。
	for _, mac := range []string{tMAC, "aa:bb:cc:dd:ee:22"} {
		row := map[string]any{"mac": mac, "status": "allowed", "online": true}
		f.c.annotateDevices([]map[string]any{row}, false)
		e := row["effective"].(map[string]any)
		if _, ok := e["observed"]; ok || e["applied"] != false || e["apply_state"] != "unavailable" || e["observation_available"] != false {
			t.Fatalf("规则读取失败不可伪装为空规则 %+v", e)
		}
	}
}

func TestPolicyLaterAPIRuleOverridesAndFaults(t *testing.T) {
	_, dir, _ := hnc08Env(t)
	s := newServer(dir)
	if r := s.limitCtl.actionScheduleSet(map[string]string{"mac": hnc08MAC, "windows": `[{"start":"22:00","end":"07:00","down_mbps":2,"up_mbps":1}]`}); !r.OK {
		t.Fatal(r)
	}
	mono := fakeMono(t)
	s.limitCtl.tick(at(28, 22, 0))
	path := s.limitCtl.statePath()
	if err := os.Rename(path, path+".save"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	s.actionMu.Lock()
	r := dispatchAction(s, "rule_set", map[string]string{"mac": hnc08MAC, "rate_down": "4200kbit", "rate_up": "2100kbit"}, true)
	s.actionMu.Unlock()
	if r.OK || r.Status != actionStatusPartial || r.Steps["manual_base"] != actionStepFailed {
		t.Fatalf("手动基线无法持久化必须回报部分失败 %+v", r)
	}
	s.limitCtl.tick(at(28, 22, 1))
	if dn, up := hnc08Cfg(t, dir); dn != "4.2" || up != "2.1" {
		t.Fatalf("预写失败时不能覆盖最新手动配置 %s/%s", dn, up)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".save", path); err != nil {
		t.Fatal(err)
	}
	s.limitCtl.tick(at(28, 22, 2))
	s = newServer(dir)
	*mono += at(29, 7, 1).Sub(at(28, 22, 0))
	s.limitCtl.tick(at(29, 7, 1))
	if dn, up := hnc08Cfg(t, dir); dn != "4.2" || up != "2.1" {
		t.Fatalf("保存恢复后丢失用户意图 %s/%s", dn, up)
	}
}

func TestPolicyCannotReleaseBasedOnAckAlone(t *testing.T) {
	f := policyTransition(t)
	saveSet, saveUnblock := limitActRuleSet, limitActBLDel
	t.Cleanup(func() { limitActRuleSet, limitActBLDel = saveSet, saveUnblock })
	limitActRuleSet = func(string, map[string]string) actionResp { return actionResp{OK: true, Status: actionStatusApplied} }
	limitActBLDel = func(string, map[string]string) actionResp {
		t.Fatal("只有回执，禁止解封")
		return actionResp{}
	}
	f.c.apply = f.c.applyViaActions
	f.tickAt(at(29, 7, 0))
	eff, _ := hnc04View(t, f.c, tMAC)
	if eff["blocked_pending_release"] != true || eff["apply_state"] != actionStatusPartial || eff["applied"] != false {
		t.Fatalf("未明确提示仍封锁 %+v", eff)
	}
}

func TestPolicyPreservesManualUnfulfilledUpload(t *testing.T) {
	for _, mode := range []string{"different", "same-down", "crash"} {
		t.Run(mode, func(t *testing.T) {
			f := policyNight(t, true)
			// 手动 10/5 降级为 10/0，尚未恢复上行。下行目标恰好与临时规则
			// 相同时也必须撤销旧补挂意图，否则上行恢复后会穿透临时时段。
			writeFileT(t, filepath.Join(f.dir, "data", "rules.json"), `{"devices":{"`+tMAC+`":{"limit_enabled":true,"down_mbps":10,"up_mbps":0,"limit_target_up_mbps":5}},"blacklist":[]}`)
			f.rules[tMAC] = limitRule{DownKbit: 10000}
			if mode == "same-down" {
				if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"22:00","end":"07:00","down_mbps":10}]`}); !r.OK {
					t.Fatal(r)
				}
			}
			f.tickExpect(at(28, 21, 59), 0, "统一补挂机制负责手动上行，不重复干预")
			if mode == "crash" {
				save := f.c.apply
				var prewrite []byte
				f.c.apply = func(mac string, from, to limitRule) applyResult {
					var err error
					prewrite, err = os.ReadFile(f.c.statePath())
					if err != nil {
						t.Fatal(err)
					}
					return save(mac, from, to)
				}
				f.tickExpect(at(28, 22, 0), 1, "进入临时时段")
				if err := os.WriteFile(f.c.statePath(), prewrite, 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				f.tickExpect(at(28, 22, 0), 1, "进入临时时段")
			}
			f.newCtl()
			f.tickExpect(at(29, 7, 0), 1, "应重新尝试完整手动目标")
			if r := f.rules[tMAC]; r != (limitRule{DownKbit: 10000, UpKbit: 5000}) {
				t.Fatalf("恢复时手动上行目标丢失 %+v", r)
			}
		})
	}
}
