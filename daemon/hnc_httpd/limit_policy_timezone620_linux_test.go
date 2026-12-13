package main

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const timezoneOldRX620 = 1500000000

func zoneMonthView620(t *testing.T, f *ctlFixture, now time.Time, want uint64, status string) {
	t.Helper()
	s := &server{hncDir: f.dir, limitCtl: f.c}
	ms := billingPeriodStart(now, 1)
	out := s.usageMonthSnapshot(t.Context(), now, ms, 1)
	if status == "unavailable" {
		if out["ok"] != false || out["available"] != false || out["data_status"] != status ||
			out["history_reason"] != "period_unverified" || out["devices"] != nil {
			t.Errorf("本期月账不可核实，实际 %v", out)
		}
		return
	}
	devices, _ := out["devices"].(map[string]rxTxPair)
	got, present := devices[tMAC]
	if !present || out["data_status"] != status || out["period_start"] != ms.Unix() || got.RX != want || got.TX != 0 {
		t.Errorf("本期 %v 应为 %d/%s，实际 %v", ms, want, status, out)
	}
}

// 通过真实策略和历史文件建立一份已生效的旧账。系统命令和通知均由本地夹具接管。
func zoneUsage620(t *testing.T, period string) (*ctlFixture, time.Time, string) {
	t.Helper()
	t.Cleanup(setQuotaNotifyExecFn(nil))
	local := time.FixedZone("UTC+8", 8*3600)
	now := time.Date(2026, 6, 5, 12, 0, 0, 0, local)
	f := newFixture(t)
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if resp := f.c.actionQuotaSet(map[string]string{"mac": tMAC, period + "_gb": "1", "action": "block"}); !resp.OK {
		t.Fatal(resp)
	}
	day := 1
	if period == "daily" {
		day = 5
	}
	old := time.Date(2026, 6, day, 1, 0, 0, 0, local)
	valid := time.Date(2026, 6, day, 1, 0, 0, 0, time.UTC)
	path := func(at time.Time) string {
		return filepath.Join(f.dir, "data/dpi_history", "stats."+at.UTC().Format("20060102")+".jsonl")
	}
	writeFileT(t, path(old), usageRow620(old, tMAC, timezoneOldRX620, 0))
	writeFileT(t, path(valid), usageRow620(valid, tMAC, 30, 0))
	f.tickExpect(now, 1, "原时区的用量超过配额")
	if !f.rules[tMAC].Blocked {
		t.Fatal("初始动作未生效")
	}
	zoneMonthView620(t, f, now, timezoneOldRX620+30, "ok")
	return f, now, path(valid)
}

func TestPolicyTimezone620Restart(t *testing.T) {
	for _, period := range []string{"daily", "monthly"} {
		for _, mode := range []string{"same", "restart", "warm"} {
			t.Run(period+"/"+mode, func(t *testing.T) {
				f, now, _ := zoneUsage620(t, period)
				shifted := mode != "same"
				now = now.Add(time.Minute)
				if shifted {
					now = now.UTC()
				}
				if mode != "warm" {
					// 加载时保留旧账凭据。首次按当前日界结算前，设备页不能把它直接当作本期用量。
					f.calls = nil
					f.newCtl()
					row := map[string]any{"mac": tMAC, "online": true}
					f.c.annotateDevices([]map[string]any{row})
					if row["quota"] != nil || len(f.calls) != 0 {
						t.Fatalf("尚未核对周期就展示配额或下发动作 %+v %v", row["quota"], f.calls)
					}
				}
				wantMonth := uint64(timezoneOldRX620 + 30)
				wantDay := uint64(0)
				if period == "daily" {
					wantDay = wantMonth
					if shifted {
						wantDay = 30
					}
				} else if shifted {
					wantMonth = 30
				}
				zoneMonthView620(t, f, now, wantMonth, "ok")
				f.calls = nil
				f.c.tick(now)
				_, q := hnc04View(t, f.c, tMAC)
				if f.rules[tMAC].Blocked == shifted || q["used_today"] != wantDay || q["used_month"] != wantMonth || q["triggered"] == shifted {
					t.Errorf("配额沿用了其他时区的窗口，日期 %s，实际 %+v", now, q)
				}
				f.c.mu.Lock()
				used := f.c.monthUsageLocked(billingPeriodStart(now, 1))[tMAC]
				f.c.mu.Unlock()
				if used != wantMonth {
					t.Errorf("全局告警用量 %d，应为 %d", used, wantMonth)
				}
				zoneMonthView620(t, f, now, wantMonth, "ok")
			})
		}
	}
}

func TestPolicyTimezone620Damaged(t *testing.T) {
	for _, mode := range []string{"recovered", "manual"} {
		t.Run(mode, func(t *testing.T) {
			f, now, path := zoneUsage620(t, "monthly")
			now = now.UTC().Add(time.Minute)
			good := usageRow620(time.Date(2026, 6, 1, 1, 0, 0, 0, time.UTC), tMAC, 30, 0)
			writeFileT(t, path, "{\n"+good)
			f.newCtl()
			zoneMonthView620(t, f, now, 30, "partial")
			f.tickExpect(now, 0, "新窗口缺损时不得解除已确认的配额")
			_, q := hnc04View(t, f.c, tMAC)
			if !f.rules[tMAC].Blocked || q["preserved"] != true || q["triggered"] != false || q["state"] != "unknown" || q["history_status"] != "partial" || q["used_month"] != uint64(30) {
				t.Errorf("历史不完整时应保留已核实限制，旧下限不得伪装成本期实测 %+v", q)
			}
			zoneMonthView620(t, f, now, 30, "partial")
			if mode == "manual" {
				if resp := f.c.actionQuotaClear(map[string]string{"mac": tMAC}); !resp.OK {
					t.Fatal(resp)
				}
			} else {
				writeFileT(t, path, good)
			}
			f.tickExpect(now.Add(2*time.Minute), 1, "手动清除或新窗口恢复后应解除过期限额")
			if f.rules[tMAC].Blocked {
				t.Fatal("过期限额未解除")
			}
		})
	}
}

func TestPolicyTimezone620MissingThenZero(t *testing.T) {
	f, now, path := zoneUsage620(t, "monthly")
	now = now.UTC().Add(time.Minute)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f.newCtl()
	zoneMonthView620(t, f, now, 0, "unavailable")
	f.tickExpect(now, 0, "时区已变且新窗口无可核实记录时不能自动解封")
	_, q := hnc04View(t, f.c, tMAC)
	if !f.rules[tMAC].Blocked || q["history_reason"] != "period_unverified" || q["preserved"] != true || q["state"] != "unknown" {
		t.Errorf("未说明当前周期无法核实 %+v", q)
	}
	zoneMonthView620(t, f, now, 0, "unavailable")
	f.newCtl()
	writeFileT(t, path, usageRow620(time.Date(2026, 6, 1, 1, 0, 0, 0, time.UTC), tMAC, 0, 0))
	f.tickExpect(now.Add(2*time.Minute), 1, "新窗口已确认零用量")
	if f.rules[tMAC].Blocked {
		t.Fatal("新周期已确认零用量仍沿用旧限制")
	}
	zoneMonthView620(t, f, now.Add(2*time.Minute), 0, "ok")
}

// 夏令时结束时，显示的小时和偏移会变，当天首秒和计费月首秒都不应变。
func TestPolicyTimezone620DST(t *testing.T) {
	t.Cleanup(setQuotaNotifyExecFn(nil))
	// 固定 2026c 的月首回拨。用只含一次转换的 TZif v1 样本，避免系统升级后
	// 失去重复午夜和账单月首重合的覆盖。真实时区由 calendarCases620 另外验证。
	zone := make([]byte, 44)
	copy(zone, "TZif")
	zone[35], zone[39], zone[43] = 1, 2, 8 // 转换次数、本地时间类型数、缩写字节数
	utc := time.Date(2026, 11, 1, 4, 30, 0, 0, time.UTC)
	zone = binary.BigEndian.AppendUint32(zone, uint32(utc.Add(30*time.Minute).Unix()))
	zone = append(zone, 1) // 从 UTC−04 切换到 UTC−05
	for i, offset := range []int32{-4 * 3600, -5 * 3600} {
		zone = binary.BigEndian.AppendUint32(zone, uint32(offset))
		zone = append(zone, byte(1-i), byte(4*i))
	}
	zone = append(zone, "CDT\x00CST\x00"...)
	loc, err := time.LoadLocationFromTZData("Test/RepeatedMonthStart", zone)
	if err != nil {
		t.Fatal(err)
	}
	first := utc.In(loc)
	second := first.Add(time.Hour)
	if first.Hour() != second.Hour() || first.Format("-0700") == second.Format("-0700") {
		t.Fatalf("未覆盖重复午夜 %s %s", first, second)
	}
	f, path := quotaInput620(t, first)
	writeFileT(t, path, usageRow620(first, tMAC, timezoneOldRX620, 0))
	f.tickExpect(first, 1, "秋季第一个午夜已超额")
	f.newCtl()
	writeFileT(t, path, usageRow620(second, tMAC, 30, 0))
	f.tickExpect(second, 0, "同一日界下不得将正常偏移变化视为账期变更")
	_, q := hnc04View(t, f.c, tMAC)
	if !f.rules[tMAC].Blocked || q["used_today"] != uint64(timezoneOldRX620) || q["used_month"] != uint64(timezoneOldRX620) {
		t.Errorf("重复午夜导致同周期下限丢失 %+v", q)
	}
	zoneMonthView620(t, f, second, timezoneOldRX620, "ok")
}

func TestPolicyTimezone620LegacyAndOwnCounters(t *testing.T) {
	f, now, path := zoneUsage620(t, "monthly")
	state := f.c.statePath()
	raw, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	var old ctlStateFile
	if err = json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	u := &old.Devices[tMAC].Usage
	// 旧版只记录日期标签和防火墙总量，无法再确定当时的历史起点。
	u.HistMonthStart = 0
	u.MonthBytes = 51
	body, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	writeFileT(t, state, string(body))
	previous := filepath.Join(filepath.Dir(path), "stats.20260531.jsonl")
	if err = os.Remove(previous); err != nil {
		t.Fatal(err)
	}
	f.newCtl()
	now = now.Add(time.Minute)
	f.tickExpect(now, 0, "升级时同名旧账下限不得直接丢弃")
	zoneMonthView620(t, f, now, timezoneOldRX620+30, "ok")
	if f.c.st.Devices[tMAC].Usage.HistMonthStart != time.Date(2026, 5, 31, 16, 0, 0, 0, time.UTC).Unix() {
		t.Fatal("旧状态未在首次刷新补齐真实周期起点")
	}
	f.newCtl()
	now = now.UTC().Add(time.Minute)
	s := &server{hncDir: f.dir, limitCtl: f.c}
	for _, warm := range []bool{false, true} {
		if warm {
			f.tickExpect(now, 1, "切区后移除不适用的旧下限")
		}
		out := s.usageMonthSnapshot(t.Context(), now, billingPeriodStart(now, 1), 1)
		missing, _ := out["split_unavailable"].([]string)
		if out == nil || len(missing) != 1 || missing[0] != tMAC || out["devices"].(map[string]rxTxPair)[tMAC] != (rxTxPair{RX: 51}) {
			t.Errorf("切区后旧版防火墙总量或方向缺失标记丢失，热读=%v，结果=%v", warm, out)
		}
	}
}

// 新窗口起点提前时，旧窗口中的每一笔仍属于本期。即使期间发生轮转，
// 已核实的较大下限仍适用，切换回来也不能把它清空。
func TestPolicyTimezone620WiderWindow(t *testing.T) {
	for _, period := range []string{"monthly", "daily"} {
		t.Run(period, func(t *testing.T) {
			f, now, path := zoneUsage620(t, period)
			label := "20260531"
			if period == "daily" {
				label = "20260604"
			}
			if err := os.Remove(filepath.Join(filepath.Dir(path), "stats."+label+".jsonl")); err != nil {
				t.Fatal(err)
			}
			for _, loc := range []*time.Location{time.FixedZone("UTC+10", 10*3600), now.Location()} {
				now = now.Add(time.Minute).In(loc)
				f.newCtl()
				zoneMonthView620(t, f, now, timezoneOldRX620+30, "ok")
				f.tickExpect(now, 0, "当前窗口包含旧窗口时应保留已证实的下限")
				_, q := hnc04View(t, f.c, tMAC)
				if !f.rules[tMAC].Blocked || q["state"] != "exceeded" || q["used_month"] != uint64(timezoneOldRX620+30) || period == "daily" && q["used_today"] != uint64(timezoneOldRX620+30) {
					t.Errorf("扩展账期丢失已确认的使用量 %+v", q)
				}
				zoneMonthView620(t, f, now, timezoneOldRX620+30, "ok")
			}
		})
	}
}

// 新窗口没有证据时，不能依据旧账重建用户已撤下的限制。
// 检查无流量不增加整月重扫频率，到正常刷新时间后仍会接收新样本。
func TestPolicyTimezone620NoReapply(t *testing.T) {
	mono := fakeMono(t)
	f, now, path := zoneUsage620(t, "monthly")
	now = now.UTC().Add(time.Minute)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	manual := limitRule{DownKbit: 4096}
	f.rules[tMAC] = manual
	f.writeRules()
	f.newCtl()
	for _, elapsed := range []time.Duration{0, 2 * time.Minute} {
		*mono = time.Hour + elapsed
		f.tickExpect(now.Add(elapsed), 0, "不得用旧账恢复已撤销的限制")
		_, q := hnc04View(t, f.c, tMAC)
		if q["state"] != "unknown" || q["triggered"] != false || q["preserved"] != false || f.rules[tMAC] != manual {
			t.Errorf("未按手动配置等待新窗口数据 %+v", q)
		}
		if elapsed == 0 {
			writeFileT(t, path, usageRow620(time.Date(2026, 6, 1, 2, 0, 0, 0, time.UTC), tMAC, 30, 0))
		}
	}
	*mono = time.Hour + limitHistEvery + time.Minute
	f.tickExpect(now.Add(limitHistEvery+time.Minute), 0, "正常刷新后应按新账核算")
	_, q := hnc04View(t, f.c, tMAC)
	if q["state"] != "ok" || q["used_month"] != uint64(30) || f.rules[tMAC] != manual {
		t.Errorf("新窗口恢复或手动配置错误 %+v", q)
	}
}
