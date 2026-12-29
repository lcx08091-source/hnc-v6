package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func quotaInput620(t *testing.T, day time.Time) (*ctlFixture, string) {
	t.Helper()
	f := newFixture(t)
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if v := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "1", "action": "block"}); !v.OK {
		t.Fatal(v)
	}
	return f, filepath.Join(f.dir, "data", "dpi_history", "stats."+day.UTC().Format("20060102")+".jsonl")
}

func usageRow620(when time.Time, mac string, rx, tx uint64) string {
	return fmt.Sprintf("{\"t\":%d,\"mac\":%q,\"rx\":%d,\"tx\":%d}\n", when.Unix(), mac, rx, tx)
}

func checkMonth620(t *testing.T, f *ctlFixture, status int, health string, rx, tx uint64) {
	t.Helper()
	s := &server{hncDir: f.dir, limitCtl: f.c}
	defer simStores.Delete(f.dir)
	rec := httptest.NewRecorder()
	s.apiUsageMonth(rec, httptest.NewRequest("GET", "/api/usage_month", nil))
	var body struct {
		OK        bool                         `json:"ok"`
		Available bool                         `json:"available"`
		Status    string                       `json:"data_status"`
		Devices   map[string]map[string]uint64 `json:"devices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if status != rec.Code || body.Status != health || body.OK != (status == 200) || body.Available != body.OK {
		t.Errorf("本期用量期望 %d %s，得到 %d %s", status, health, rec.Code, rec.Body.String())
	}
	if status != 200 && body.Devices != nil {
		t.Error("不可用时仍返回数据")
	}
	if status == 200 && health != "empty" {
		got := body.Devices[tMAC]
		r, rok := got["rx"]
		x, xok := got["tx"]
		if !rok || !xok || r != rx || x != tx {
			t.Errorf("页面按小写读取应得到 %d/%d，实际 %v", rx, tx, got)
		}
	}
}

func TestPolicyHistory620ColdAndWarmContract(t *testing.T) {
	now := time.Now()
	f, path := quotaInput620(t, now)
	checkMonth620(t, f, 200, "empty", 0, 0)
	row := usageRow620(now, strings.ToUpper(tMAC), 56, 21)
	writeFileT(t, path, row)
	checkMonth620(t, f, 200, "ok", 56, 21)
	f.tickExpect(now, 0, "未达配额")
	checkMonth620(t, f, 200, "ok", 56, 21)
}

func TestPolicyHistory620UncommittedBytes(t *testing.T) {
	now := nowBase()
	f, path := quotaInput620(t, now)
	writeFileT(t, path, usageRow620(now, tMAC, 1600000000, 20))
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	checkMonth620(t, f, 503, "unavailable", 0, 0)
	f.tickExpect(now, 0, "写锁内新增的未提交字节不能触发封锁")
	if err = file.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if err = syscall.Flock(int(file.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	f.tickExpect(now.Add(90*time.Second), 0, "写入回滚后配额不应抬高")
	if got := f.c.MonthUsage()[tMAC]; got != 0 {
		t.Fatalf("保留了未提交的用量 %d", got)
	}
	writeFileT(t, path, usageRow620(now, tMAC, 1700000000, 30))
	f.tickExpect(now.Add(20*time.Minute), 1, "真实提交后重新判断")
}

func TestPolicyHistory620ColdReadFailureRetries(t *testing.T) {
	now := nowBase()
	f, path := quotaInput620(t, now)
	writeFileT(t, path, "{\n")
	checkMonth620(t, f, 503, "unavailable", 0, 0)
	f.tickExpect(now, 0, "损坏历史不能触发策略")
	writeFileT(t, path, usageRow620(now, tMAC, 1700000000, 30))
	f.tickExpect(now.Add(90*time.Second), 1, "暂时读失败不得把零值当成十五分钟有效缓存")
	if !f.rules[tMAC].Blocked {
		t.Fatal("恢复后未生效")
	}
	writeFileT(t, path, "{\n")
	f.tickExpect(now.Add(20*time.Minute), 0, "同周期已确认下限保留")
	checkMonth620(t, f, 200, "partial", 1700000000, 30)
}

func TestPolicyHistory620BadAliasPreservesLastFloor(t *testing.T) {
	now := nowBase()
	const old = "aa:bb:cc:dd:ee:09"
	f, path := quotaInput620(t, now)
	if err := saveMACAliases(f.dir, map[string]string{old: tMAC}); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, path, usageRow620(now, old, 1600000000, 11))
	f.tickExpect(now, 1, "合并后有效记录应触发配额")
	for i, raw := range []string{"{", fmt.Sprintf(`{"%s":"%s","%s":"aa:bb:cc:dd:ee:04"}`, old, tMAC, old)} {
		writeFileT(t, macAliasesPath(f.dir), raw)
		if i == 1 {
			f.newCtl()
		}
		f.tickExpect(now.Add(time.Duration(i+1)*time.Minute), 0, "别名损坏不能解释成已解除绑定")
		if !f.rules[tMAC].Blocked || f.c.MonthUsage()[tMAC] != 1600000011 {
			t.Fatal("本期下限丢失")
		}
	}
	writeFileT(t, macAliasesPath(f.dir), "{}")
	f.tickExpect(now.Add(3*time.Minute), 1, "已确认解除合并，按实际归属重算")
	if f.rules[tMAC].Blocked {
		t.Fatal("误沿用合并前的配额")
	}
}

func TestPolicyHistory620BadRowsAndOverflow(t *testing.T) {
	now := time.Now()
	f, path := quotaInput620(t, now)
	good := usageRow620(now, tMAC, 80, 20)
	overflow := usageRow620(now, tMAC, ^uint64(0)-60, 0)
	duplicate := strings.Replace(good, `"rx":80`, `"rx":80,"rx":1500000000`, 1)
	writeFileT(t, path, good+overflow+duplicate)
	checkMonth620(t, f, 200, "partial", 80, 20)
	f.tickExpect(now, 0, "溢出与重复字段不能抬高已核实下限")
	if got := f.c.MonthUsage()[tMAC]; got != 100 {
		t.Fatalf("错误下限 %d", got)
	}
	checkMonth620(t, f, 200, "partial", 80, 20)
}

func TestPolicyHistory620Midnight(t *testing.T) {
	for _, period := range []string{"daily", "monthly"} {
		for _, stale := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/stale%v", period, stale), func(t *testing.T) {
				mono := fakeMono(t)
				base := at(28, 23, 59).Add(time.Second)
				if period == "monthly" {
					base = at(30, 23, 59).Add(time.Second)
				}
				f := newFixture(t)
				f.rules[tMAC] = limitRule{DownKbit: 10000, UpKbit: 5000}
				f.writeRules()
				f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
				if v := f.c.actionQuotaSet(map[string]string{"mac": tMAC, period + "_gb": "0.001", "action": "throttle"}); !v.OK {
					t.Fatal(v)
				}
				path := filepath.Join(f.dir, "data", "dpi_history", "stats."+base.UTC().Format("20060102")+".jsonl")
				writeFileT(t, path, usageRow620(base, tMAC, 2<<20, 0))
				f.tickExpect(base, 1, "上期真实超额")
				dev := filepath.Join(f.dir, "data", "devices.json")
				for _, online := range []bool{false, true} {
					now := base.Add(80 * time.Second)
					if online {
						now = now.Add(time.Minute)
					}
					sample := now.Add(-time.Second)
					if stale && !online {
						sample = base.Add(57 * time.Second)
					}
					writeFileT(t, dev, fmt.Sprintf(`{"%s":{"ip":"192.168.43.10","last_seen":%d,"online":%t,"rx_bytes":%d,"tx_bytes":0}}`, tMAC, sample.Unix(), online, 2<<20))
					if err := os.Chtimes(dev, sample, sample); err != nil {
						t.Fatal(err)
					}
					*mono = time.Hour + now.Sub(base)
					f.c.tick(now)
					_, q := hnc04View(t, f.c, tMAC)
					if (q["state"] == "exceeded") == stale {
						t.Errorf("时刻 %v 采样 %v 误判 %+v", now, sample, q)
					}
					if stale && q["used_today"] != uint64(0) {
						t.Error("前一日增量算入新日")
					}
					if period == "daily" && q["used_month"] != uint64(2<<20) {
						t.Errorf("日切换丢失月增量 %v", q["used_month"])
					}
				}
				want := 1000
				if stale {
					want = 10000
				}
				if got := f.rules[tMAC].DownKbit; got != want {
					t.Errorf("重连后实际 %d 目标 %d", got, want)
				}
			})
		}
	}
}

func TestPolicyHistory620OldStateDuringDamage(t *testing.T) {
	now := nowBase()
	f, path := quotaInput620(t, now)
	writeFileT(t, path, usageRow620(now, tMAC, 1700000000, 20))
	f.tickExpect(now, 1, "先确认当期配额已执行")
	raw, err := os.ReadFile(f.c.statePath())
	if err != nil {
		t.Fatal(err)
	}
	var old ctlStateFile
	if err = json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	st := old.Devices[tMAC]
	st.Usage.HistDay, st.Usage.HistMonthRx, st.Usage.HistMonthTx = 0, 0, 0
	b, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	writeFileT(t, f.c.statePath(), string(b))
	writeFileT(t, path, "{\n")
	f.newCtl()
	f.tickExpect(now.Add(time.Minute), 0, "旧状态缺少下限且当期历史文件暂不可读")
	_, q := hnc04View(t, f.c, tMAC)
	if !f.rules[tMAC].Blocked || q["history_status"] != "unavailable" || q["preserved"] != true {
		t.Fatalf("历史不可用未说明保留原因 %+v", q)
	}
	writeFileT(t, path, usageRow620(now, tMAC, 10, 20))
	f.tickExpect(now.Add(2*time.Minute), 1, "恢复后按核实的当期用量重新判断")
}

func TestPolicyHistory620RealZero(t *testing.T) {
	now := nowBase()
	f, _ := quotaInput620(t, now)
	// 旧版设备表以文件时间区分采样。推进策略时钟不会产生新快照。
	setSampleTime := func(at time.Time) {
		t.Helper()
		if err := os.Chtimes(filepath.Join(f.dir, "data", "devices.json"), at, at); err != nil {
			t.Fatal(err)
		}
	}
	setSampleTime(now)
	f.tickExpect(now, 0, "首条只建立基线")
	checkMonth620(t, f, 200, "empty", 0, 0)
	f.tickExpect(now.Add(30*time.Second), 0, "重读同一快照不能算作零增长")
	checkMonth620(t, f, 200, "empty", 0, 0)
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	setSampleTime(now.Add(time.Minute))
	f.tickExpect(now.Add(time.Minute), 0, "同周期再次测得零增长")
	checkMonth620(t, f, 200, "ok", 0, 0)
	// 文件时间精度较低时，真实变化仍应入账且只能计入一次。
	f.writeDevices(map[string][2]int64{tMAC: {18, 7}})
	setSampleTime(now.Add(time.Minute))
	f.tickExpect(now.Add(90*time.Second), 0, "同一文件时间但计数变更")
	checkMonth620(t, f, 200, "ok", 18, 7)
	f.tickExpect(now.Add(2*time.Minute), 0, "再次读到同一计数")
	checkMonth620(t, f, 200, "ok", 18, 7)
}

func TestPolicyHistory620AliasDisappears(t *testing.T) {
	old := "aa:bb:cc:dd:ee:09"
	now := nowBase()
	f, path := quotaInput620(t, now)
	if err := saveMACAliases(f.dir, map[string]string{old: tMAC}); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, path, usageRow620(now, old, 1700000000, 30))
	f.tickExpect(now, 1, "超过合计配额")
	if err := os.Remove(macAliasesPath(f.dir)); err != nil {
		t.Fatal(err)
	}
	f.newCtl()
	f.tickExpect(now.Add(time.Minute), 0, "重启后文件缺失不能清掉已确认归属")
	if !f.rules[tMAC].Blocked {
		t.Fatal("旧地址用量被清零")
	}
	checkMonth620(t, f, 200, "partial", 1700000000, 30)
	if err := saveMACAliases(f.dir, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	f.tickExpect(now.Add(90*time.Second), 1, "合法解绑立即重算")
}

func TestPolicyHistory620CounterSnapshots(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(f.dir, "data", "devices.json")
	now := nowBase()
	for _, cached := range []bool{false, true} {
		writeFileT(t, path, fmt.Sprintf(`{"%s":{"ip":"192.168.43.10","last_seen":%d,"rx_bytes":9007199254740993,"tx_bytes":"9223372036854775807"}}`, tMAC, now.Unix()))
		if _, err := f.c.jsonCache.read(path); err != nil {
			t.Fatal(err)
		}
		obs, ok := f.c.readDevices(cached, now)
		got := obs[tMAC]
		if !ok || !got.hasCnt || !got.online || got.rx != 9007199254740993 || got.tx != 9223372036854775807 {
			t.Fatalf("缓存 %t 丢失精度 %+v", cached, got)
		}
		writeFileT(t, path, fmt.Sprintf(`{"%s":{"rx_bytes":1.2,"tx_bytes":0}}`, tMAC))
		if obs, ok = f.c.readDevices(cached, now); !ok || obs[tMAC].hasCnt {
			t.Fatalf("非整数字节进入基线 %+v", obs)
		}
		writeFileT(t, path, fmt.Sprintf(`{"%s":{"rx_bytes":2,"rx_bytes":5,"tx_bytes":0}}`, tMAC))
		if _, ok = f.c.readDevices(cached, now); ok {
			t.Fatal("冲突字段被接受")
		}
	}
}

func TestPolicyHistory620SimBillingPeriod(t *testing.T) {
	s, _ := simTestEnv(t)
	mustOK(t, dispatchAction(s, "sim_preset", map[string]string{"preset": "busy"}, false), "preset")
	now := time.Now()
	start := localDayStart(now).AddDate(0, 0, -3)
	src := map[string]any{"data_status": "empty", "devices": map[string]rxTxPair{}}
	view := s.simMergeUsageMonth(src, now, start)
	if view["data_status"] != "ok" || src["data_status"] != "empty" {
		t.Fatal("模拟状态没有隔离")
	}
	devices := view["devices"].(map[string]any)
	want := simLimitInfos(s.hncDir, now, start)
	if len(want) == 0 || len(devices) != len(want) {
		t.Fatal("模拟设备数错误")
	}
	for mac, r := range want {
		d := devices[mac].(map[string]any)
		if d["rx"].(uint64)+d["tx"].(uint64) != r.Month {
			t.Fatalf("%s 模拟用量与同日配额不符 %v %+v", mac, d, r)
		}
	}
}

// 旧版状态可能只有合计。卡片仍可显示总量，接口不能让其他消费者
// 将过渡字段中的完整合计当成已测得的单向流量。
func TestPolicyHistory620UnknownSplitAcrossRestart(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		historyRX, historyTX uint64
		wantRX, wantTX       uint64
		unavailable          bool
	}{
		{"legacy", 0, 0, 120, 0, true},
		{"smaller", 20, 10, 120, 0, true},
		{"equal", 40, 80, 40, 80, false},
		{"higher", 60, 70, 60, 70, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			f, path := quotaInput620(t, now)
			f.tickExpect(now, 0, "建立旧版账本")
			raw, err := os.ReadFile(f.c.statePath())
			if err != nil {
				t.Fatal(err)
			}
			var old ctlStateFile
			if err := json.Unmarshal(raw, &old); err != nil {
				t.Fatal(err)
			}
			if old.Devices[tMAC] == nil {
				t.Fatal("设备缺失")
			}
			u := &old.Devices[tMAC].Usage
			u.MonthBytes, u.MonthRx, u.MonthTx = 120, 0, 0
			b, err := json.Marshal(old)
			if err != nil {
				t.Fatal(err)
			}
			writeFileT(t, f.c.statePath(), string(b))
			if tc.historyRX+tc.historyTX > 0 {
				writeFileT(t, path, usageRow620(now, tMAC, tc.historyRX, tc.historyTX))
			}
			f.newCtl()
			defer simStores.Delete(f.dir)
			s := &server{hncDir: f.dir, limitCtl: f.c}
			for _, phase := range []string{"冷读", "定时刷新", "缓存"} {
				if phase == "定时刷新" {
					f.tickExpect(now.Add(2*time.Second), 0, "旧账仍保留原始总量")
				}
				w := httptest.NewRecorder()
				s.apiUsageMonth(w, httptest.NewRequest("GET", "/api/usage_month", nil))
				var report struct {
					Missing []string            `json:"split_unavailable"`
					Status  string              `json:"data_status"`
					Devices map[string]rxTxPair `json:"devices"`
				}
				if e := json.Unmarshal(w.Body.Bytes(), &report); e != nil || w.Code != 200 || report.Status != "ok" {
					t.Fatalf("%s 月用量未能正常读取 %s %v", phase, w.Body.String(), e)
				}
				p := report.Devices[tMAC]
				if p.RX != tc.wantRX || p.TX != tc.wantTX ||
					tc.unavailable && (len(report.Missing) != 1 || report.Missing[0] != tMAC) || !tc.unavailable && len(report.Missing) != 0 {
					t.Errorf("%s 旧账方向状态与合计不一致 %s", phase, w.Body.String())
				}
				if phase != "冷读" && f.c.MonthUsage()[tMAC] != tc.wantRX+tc.wantTX {
					t.Errorf("配额用量与接口不一致 %v", f.c.MonthUsage())
				}
			}
		})
	}
}
