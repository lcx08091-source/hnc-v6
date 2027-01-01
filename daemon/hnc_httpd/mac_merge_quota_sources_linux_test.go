//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mergeQuotaLab(t *testing.T) (*quotaLab, *server) {
	t.Helper()
	anchor := time.Now().UTC().AddDate(0, 0, -12)
	r := quotaLabStart(t, time.Date(anchor.Year(), anchor.Month(), 12, 12, 0, 0, 0, time.UTC))
	return r, &server{hncDir: r.dir, limitCtl: r.c, jsonCache: newJSONFileCache()}
}

func mergeQuotaSample(r *quotaLab, mb int, binding string, tick bool) {
	b := uint64(mb) << 20
	row := fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.14","last_seen":%d,"online":true,"iface":"wlan2","stats_binding":%q,"rx_bytes":%d,"tx_bytes":0,"stats_families":[%d,0,0,0]}}`, identityA, r.now.Unix(), binding, b, b)
	r.snapshotWithStep(row, tick, 5*time.Second)
}

func mergeQuotaHistory(r *quotaLab, at time.Time, mac string, amount uint64) string {
	p := filepath.Join(r.dir, "data/dpi_history/stats."+at.UTC().Format("20060102")+".jsonl")
	writeFileT(r.t, p, usageRow620(at, mac, amount, 0))
	return p
}

func splitQuotaLab(t *testing.T, s *server, now time.Time) {
	t.Helper()
	s.actionMu.Lock()
	defer s.actionMu.Unlock()
	result, err := s.deviceUnmerge(identityA, identityB, false, now)
	if err != nil || len(result.Warnings) > 0 || result.LegacyFallback {
		t.Fatalf("拆分失败 %+v %v", result, err)
	}
}

func checkMergeMonth(r *quotaLab, s *server, stage string, src, dst uint64) {
	r.t.Helper()
	out := s.usageMonthSnapshot(r.t.Context(), r.now, billingPeriodStart(r.now, 1), 1)
	rows, _ := out["devices"].(map[string]rxTxPair)
	if rows[identityA] != (rxTxPair{RX: src}) || rows[identityB] != (rxTxPair{RX: dst}) {
		r.t.Errorf("%s 月账得到 %v，应为 A=%d B=%d", stage, rows, src, dst)
	}
}

func TestMergeQuotaLastSample(t *testing.T) {
	for _, same := range []bool{true, false} {
		binding, expect := "stable", uint64(8<<20)
		if !same {
			binding = "replacement"
			expect = 2 << 20
		}
		t.Run(binding, func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			mergeQuotaSample(r, 0, "stable", true)
			mergeQuotaSample(r, 1, "stable", true)
			mergeQuotaSample(r, 7, binding, false)
			mergeAt(t, s, identityA, identityB, r.now)
			checkMergeMonth(r, s, "移交", 0, expect-(1<<20))
			mergeQuotaSample(r, 7, binding, true)
			splitQuotaLab(t, s, r.now)
			mergeQuotaSample(r, 8, binding, true)
			checkMergeMonth(r, s, "拆分后", expect, 0)
		})
	}
}

func TestMergeQuotaReturningOwner(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.quota(identityB, "monthly_gb", "1")
	mergeQuotaSample(r, 0, "old", true)
	mergeAt(t, s, identityA, identityB, r.now)
	mmWrite(t, r.dir, "data/device_names.json", map[string]string{identityB: "新的备注"})
	mergeQuotaSample(r, 0, "new", true)
	mergeQuotaHistory(r, r.now, identityA, 2<<30)
	r.c.histAt = time.Time{}
	mergeQuotaSample(r, 2048, "new", true)
	if loadMACAliases(r.dir)[identityA] != identityB {
		t.Fatal("测试前提不符，旧地址已自动拆分")
	}
	checkMergeMonth(r, s, "重新上线", 2<<30, 0)
	if r.rules[identityB].Blocked {
		t.Error("旧地址独立上线，目标设备不应因同份流量被断网")
	}
	r.checkpoint()
	r.newCtl()
	s.limitCtl = r.c
	checkMergeMonth(r, s, "重启冷读", 2<<30, 0)
}

func TestMergeQuotaRotatedHistory(t *testing.T) {
	r, s := mergeQuotaLab(t)
	const used = 1800000000
	r.quota(identityB, "monthly_gb", "1")
	p := mergeQuotaHistory(r, r.now.Add(-time.Minute), identityB, used)
	mergeQuotaSample(r, 0, "old", true)
	checkMergeMonth(r, s, "轮转前", 0, used)
	if !r.rules[identityB].Blocked {
		t.Fatal("测试前提不符，目标未触发配额")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	mergeAt(t, s, identityA, identityB, r.now)
	checkMergeMonth(r, s, "合并冷读", 0, used)
	mergeQuotaSample(r, 0, "old", true)
	checkMergeMonth(r, s, "重算", 0, used)
	if !r.rules[identityB].Blocked {
		t.Error("空源合并不能让已确认超额的目标自动解封")
	}
	splitQuotaLab(t, s, r.now)
	checkMergeMonth(r, s, "拆分", 0, used)
}

func TestMergeQuotaMixedCounters(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.quota(identityB, "monthly_gb", "1")
	const part = 700 << 20
	mergeQuotaHistory(r, r.now.Add(-time.Hour), identityB, part)
	mergeQuotaSample(r, 0, "old", true)
	mergeQuotaSample(r, 700, "old", true)
	checkMergeMonth(r, s, "合并前", part, part)
	mergeAt(t, s, identityA, identityB, r.now)
	checkMergeMonth(r, s, "合并冷读", 0, 2*part)
	mergeQuotaSample(r, 700, "old", true)
	checkMergeMonth(r, s, "转入后", 0, 2*part)
	r.c.mu.Lock()
	totals := r.c.monthUsageLocked(billingPeriodStart(r.now, 1))
	r.c.mu.Unlock()
	if totals[identityA] != 0 || totals[identityB] != 2*part {
		t.Fatalf("全局告警与合并月账不一致 %v", totals)
	}
	if !r.rules[identityB].Blocked {
		t.Error("不同设备的两笔独立用量未合计")
	}
	splitQuotaLab(t, s, r.now)
	checkMergeMonth(r, s, "拆分后", part, part)
}

// 合并前与合并后的同一 MAC 分别计量。旧日账与已移交的计数重叠，不能再加一次。
// 轮转丢失原文件后，旧来源仍须单独可撤销，不能给新会话用错下限。
func TestMergeQuotaSplitSources(t *testing.T) {
	r, s := mergeQuotaLab(t)
	const mb = 1 << 20
	r.quota(identityB, "monthly_gb", "10")
	mergeQuotaSample(r, 0, "a", true)
	mergeQuotaSample(r, 10, "a", true)
	at := r.now.Add(-2 * time.Second)
	file := mergeQuotaHistory(r, at, identityA, 12*mb)
	mergeAt(t, s, identityA, identityB, r.now)
	mergeQuotaSample(r, 0, "b", true)
	writeFileT(t, file, usageRow620(at, identityA, 12*mb, 0)+usageRow620(r.now, identityA, 4*mb, 0))
	r.c.histAt = time.Time{}
	mergeQuotaSample(r, 3, "b", true)
	checkMergeMonth(r, s, "两来源同时存在", 4*mb, 12*mb)
	r.checkpoint()
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	r.newCtl()
	s.limitCtl = r.c
	checkMergeMonth(r, s, "重启轮转", 4*mb, 12*mb)
	r.c.tick(r.now)
	checkMergeMonth(r, s, "重算后", 4*mb, 12*mb)
	splitQuotaLab(t, s, r.now)
	checkMergeMonth(r, s, "拆分归还", 16*mb, 0)
}

// 历史此前没有触发防火墙计数器建档。两份相互独立的日账都应计入。
func TestMergeQuotaHistoryOnly(t *testing.T) {
	r, s := mergeQuotaLab(t)
	at := r.now.Add(-time.Minute)
	path := mergeQuotaHistory(r, at, identityA, 600)
	writeFileT(t, path, usageRow620(at, identityA, 600, 0)+usageRow620(at, identityB, 300, 0))
	mergeAt(t, s, identityA, identityB, r.now)
	checkMergeMonth(r, s, "没有防火墙计数器", 0, 900)
	r.newCtl()
	s.limitCtl = r.c
	checkMergeMonth(r, s, "冷读", 0, 900)
}

func TestMergeQuotaChain(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.quota(identityC, "monthly_gb", "10")
	const mb = 1 << 20
	sample := func(n int) {
		r.snapshotWithStep(fmt.Appendf(nil, `{
        "%s":{"ip":"192.168.43.11","last_seen":%d,"online":true,"rx_bytes":%d,"tx_bytes":0,"stats_binding":"same1","stats_families":[%d,0,0,0]},
        "%s":{"ip":"192.168.43.12","last_seen":%d,"online":true,"rx_bytes":0,"tx_bytes":%d,"stats_binding":"same2","stats_families":[0,%d,0,0]}
        }`, identityA, r.now.Unix(), n, n, identityB, r.now.Unix(), 2*n, 2*n), true, 5*time.Second)
	}
	sample(0)
	sample(5 * mb)
	at := r.now.Add(-time.Minute)
	path := mergeQuotaHistory(r, at, identityA, 8*mb)
	writeFileT(t, path, usageRow620(at, identityA, 8*mb, 0)+usageRow620(at, identityB, 0, 1*mb)+usageRow620(at, identityC, 4*mb, 0))
	mergeAt(t, s, identityA, identityB, r.now)
	mergeAt(t, s, identityB, identityC, r.now)
	for i := 0; i < 3; i++ {
		out := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, 1), 1)
		rows, _ := out["devices"].(map[string]rxTxPair)
		if rows[identityC] != (rxTxPair{12 * mb, 10 * mb}) || rows[identityA] != (rxTxPair{}) || rows[identityB] != (rxTxPair{}) {
			t.Errorf("第 %d 轮合计错误 %v", i, rows)
		}
		r.c.tick(r.now)
		r.jump(5 * time.Second)
		if i == 1 {
			r.checkpoint()
			r.newCtl()
			s.limitCtl = r.c
		}
	}
}

func TestMergeQuotaSplitIndependentSources(t *testing.T) {
	for _, oldDPI := range []bool{false, true} {
		t.Run(fmt.Sprint("oldDPI=", oldDPI), func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			r.quota(identityA, "daily_gb", "1")
			const portion = 700 << 20
			first, next := 700, 0
			if oldDPI {
				first, next = next, first
				mergeQuotaHistory(r, r.now.Add(-time.Minute), identityA, portion)
			}
			mergeQuotaSample(r, 0, "a", true)
			mergeQuotaSample(r, first, "a", true)
			mergeAt(t, s, identityA, identityB, r.now)
			mergeQuotaSample(r, 0, "b", true)
			if !oldDPI {
				mergeQuotaHistory(r, r.now, identityA, portion)
			}
			r.c.histAt = time.Time{}
			mergeQuotaSample(r, next, "b", true)
			checkMergeMonth(r, s, "拆分前", portion, portion)
			splitQuotaLab(t, s, r.now)
			checkMergeMonth(r, s, "独立来源不得互相抵消", 2*portion, 0)
			r.newCtl()
			s.limitCtl = r.c
			checkMergeMonth(r, s, "拆分后冷读", 2*portion, 0)
			mergeQuotaSample(r, next+5, "b", true)
			if !r.rules[identityA].Blocked {
				t.Error("归还后未执行日配额")
			}
			if oldDPI {
				checkMergeMonth(r, s, "拆分后继续计数", 2*portion+(5<<20), 0)
			}
		})
	}
}
func TestMergeQuotaLegacyIncomingAlias(t *testing.T) {
	r, s := mergeQuotaLab(t)
	if err := saveMACAliasesAt(r.dir, map[string]string{identityA: identityB}, r.now.Unix(), nil); err != nil {
		t.Fatal(err)
	}
	r.quota(identityB, "monthly_gb", "1")
	const used = 700 << 20
	mergeQuotaHistory(r, r.now.Add(-time.Minute), identityA, used)
	r.c.tick(r.now)
	checkMergeMonth(r, s, "旧别名表", 0, used)
	mergeAt(t, s, identityB, identityC, r.now)
	for i := 0; i < 2; i++ {
		v := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, 1), 1)
		rows, _ := v["devices"].(map[string]rxTxPair)
		if rows[identityC] != (rxTxPair{RX: used}) || rows[identityB] != (rxTxPair{}) {
			t.Errorf("第 %d 轮旧版迁移重复入账 %v", i, rows)
		}
		r.c.tick(r.now)
	}
	if r.rules[identityC].Blocked {
		t.Error("误触发合并后配额")
	}
}
func TestMergeQuotaExpiredBinding(t *testing.T) {
	r, s := mergeQuotaLab(t)
	mergeAt(t, s, identityA, identityB, r.now)
	r.jump(91 * 24 * time.Hour)
	mergeAt(t, s, identityB, identityA, r.now)
}
func TestMergeQuotaTimezoneOnSplit(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.now = r.now.In(time.FixedZone("east", 8*3600))
	r.quota(identityA, "daily_gb", "4")
	mergeQuotaHistory(r, dayStart(r.now).Add(2*time.Hour), identityA, 2<<30)
	r.c.tick(r.now)
	if r.c.st.Devices[identityA].Usage.HistDay != 2<<30 {
		t.Fatal("场景应已记录原时区历史")
	}
	mergeAt(t, s, identityA, identityB, r.now)
	r.now = r.now.UTC()
	splitQuotaLab(t, s, r.now)
	r.quota(identityA, "daily_gb", "1")
	r.c.tick(r.now)
	if r.rules[identityA].Blocked {
		t.Error("切换时区后用昨日流量误封")
	}
}

func TestMergeQuotaRebootShift(t *testing.T) {
	r, s := mergeQuotaLab(t)
	loc := time.FixedZone("east", 9*3600)
	r.now = r.now.In(loc)
	r.quota(identityB, "monthly_gb", "1")
	mergeQuotaHistory(r, time.Date(r.now.Year(), r.now.Month(), 1, 3, 0, 0, 0, loc), identityA, 2<<30)
	mergeAt(t, s, identityA, identityB, r.now)
	r.c.tick(r.now)
	if !r.rules[identityB].Blocked {
		t.Fatal("应触发原时区月配额")
	}
	r.checkpoint()
	r.now = r.now.UTC()
	r.newCtl()
	s.limitCtl = r.c
	v := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, 1), 1)
	if v["history_reason"] != unverifiedPeriod {
		t.Errorf("冷读缺少时区变更提示 %v", v)
	}
	r.c.tick(r.now)
	if !r.rules[identityB].Blocked {
		t.Error("缺本月凭据时丢失了已确认的限制")
	}
	mergeQuotaHistory(r, r.now, identityA, 0)
	r.c.histAt = time.Time{}
	r.c.tick(r.now)
	if r.rules[identityB].Blocked {
		t.Error("新窗口有可信零值仍阻断")
	}
}

func TestMergeQuotaReturnDPIRotation(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.quota(identityB, "monthly_gb", "1")
	mergeAt(t, s, identityA, identityB, r.now)
	r.jump(5 * time.Second)
	const used = 700 << 20
	path := mergeQuotaHistory(r, r.now, identityA, used)
	r.c.tick(r.now)
	checkMergeMonth(r, s, "仅有历史的重连", used, 0)
	r.checkpoint()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.newCtl()
	s.limitCtl = r.c
	checkMergeMonth(r, s, "重连后重启", used, 0)
	splitQuotaLab(t, s, r.now)
	checkMergeMonth(r, s, "重连后拆分", used, 0)
}

func TestMergeQuotaIdleRebilling(t *testing.T) {
	r, s := mergeQuotaLab(t)
	const used = 700 << 20
	mergeQuotaSample(r, 0, "a", true)
	mergeQuotaSample(r, 700, "a", true)
	mergeQuotaHistory(r, r.now.Add(-time.Minute), identityA, used)
	mergeAt(t, s, identityA, identityB, r.now)
	r.jump(13 * 24 * time.Hour)
	r.snapshot([]byte("{}"), true)
	r.quota(identityB, "monthly_gb", "1")
	for _, day := range []string{"20", "1"} {
		if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": day}, r.now); !v.OK {
			t.Fatal(v)
		}
		r.snapshot([]byte("{}"), true)
	}
	checkMergeMonth(r, s, "两次改结算日", 0, used)
	if r.rules[identityB].Blocked {
		t.Error("重复计入同一笔用量")
	}
}

func TestMergeQuotaRepeatedSplit(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.quota(identityB, "monthly_gb", "10")
	const mb = 1 << 20
	mergeQuotaSample(r, 0, "first", true)
	mergeQuotaSample(r, 10, "first", true)
	mergeAt(t, s, identityA, identityB, r.now)
	mergeQuotaSample(r, 0, "second", true)
	p := mergeQuotaHistory(r, r.now, identityA, 25*mb)
	r.c.histAt = time.Time{}
	mergeQuotaSample(r, 5, "second", true)
	splitQuotaLab(t, s, r.now)
	checkMergeMonth(r, s, "拆分一", 35*mb, 0)
	mergeQuotaSample(r, 7, "second", true)
	// 主动拆分已建立两台设备不可自动再合并的标记。此处模拟用户确认。
	s.actionMu.Lock()
	res, err := s.deviceMerge(identityA, identityB, true, r.now)
	s.actionMu.Unlock()
	if err != nil || len(res.Warnings) > 0 {
		t.Fatalf("再次合并 %+v %v", res, err)
	}
	checkMergeMonth(r, s, "合并二", 0, 35*mb)
	mergeQuotaSample(r, 0, "third", true)
	mergeQuotaSample(r, 13, "third", true)
	checkMergeMonth(r, s, "重连二", 13*mb, 35*mb)
	splitQuotaLab(t, s, r.now)
	checkMergeMonth(r, s, "拆分二", 48*mb, 0)
	r.c.tick(r.now)
	r.checkpoint()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	r.newCtl()
	s.limitCtl = r.c
	checkMergeMonth(r, s, "拆分二重启", 48*mb, 0)
	mergeQuotaSample(r, 16, "third", true)
	checkMergeMonth(r, s, "拆分后新流量", 51*mb, 0)
	r.jump(35 * 24 * time.Hour)
	r.snapshot([]byte("{}"), true)
	checkMergeMonth(r, s, "自然换期", 0, 0)
}

func TestMergeQuotaLedgerDecode(t *testing.T) {
	rec := func(to string, n int) usageHandoff {
		v := usageHandoff{To: to}
		for i := 1; i <= n; i++ {
			v.Parts = append(v.Parts, usagePeriod{Until: int64(i)})
		}
		return v
	}
	check := func(name string, m map[string]usageHandoff, ok bool) {
		t.Helper()
		state := ctlStateFile{Version: 1, Handoffs: m, Devices: map[string]*ctlDevState{}}
		raw, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = decodePolicyState(raw); (err == nil) != ok {
			t.Errorf("%s 结果异常 %v", name, err)
		}
	}
	check("兼容旧版", nil, true)
	check("有效的已拆分分段", map[string]usageHandoff{identityA: rec("", 2)}, true)
	check("循环", map[string]usageHandoff{identityA: rec(identityB, 1), identityB: rec(identityA, 1)}, false)
	check("缺少分界", map[string]usageHandoff{identityA: rec(identityB, 0)}, false)
	check("超过容量", map[string]usageHandoff{identityA: rec(identityB, 2*macAliasesMax+1)}, false)
	parts := rec(identityB, 2)
	parts.Parts[0].Until = 4
	check("无序分界", map[string]usageHandoff{identityA: parts}, false)
}

func TestMergeQuotaAliasUnavailable(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.quota(identityB, "monthly_gb", "1")
	mergeQuotaSample(r, 0, "a", true)
	mergeQuotaSample(r, 700, "a", true)
	const portion = 700 << 20
	mergeQuotaHistory(r, r.now.Add(-time.Minute), identityB, portion)
	mergeAt(t, s, identityA, identityB, r.now)
	r.c.tick(r.now)
	path := macAliasesPath(r.dir)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	writeFileT(t, path, "{")
	r.c.tick(r.now)
	if !r.rules[identityB].Blocked || r.c.histIssue != "aliases_unavailable" {
		t.Fatalf("别名故障时既有凭据异常 %v %s", r.rules, r.c.histIssue)
	}
	checkMergeMonth(r, s, "暂时不可读", 0, 2*portion)
	writeFileT(t, path, string(raw))
	r.c.tick(r.now)
	if r.c.histIssue != "" {
		t.Fatalf("别名恢复后仍有异常 %s", r.c.histIssue)
	}
	checkMergeMonth(r, s, "恢复后", 0, 2*portion)
}
