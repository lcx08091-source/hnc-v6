package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// 用同一份合成 siminfo 驱动默认卡与 NetworkStats 两条路径。
const billingSIMs = "Row: 0 _id=11, sim_id=0, carrier_name=Alpha\nRow: 1 _id=33, sim_id=1, carrier_name=Beta"

type billingTest struct {
	*puEngine
	fake   *puFake
	rows   string
	active string
	probes int
}

func newBillingTest(t *testing.T, mode, active string, config map[string]string) *billingTest {
	t.Helper()
	dir := clockTestDir(t)
	config["use_netstats"] = mode
	if r := actionPhoneUsageSetAt(dir, config, calNow.Add(-3*time.Minute)); !r.OK {
		t.Fatal(r)
	}
	b := &billingTest{
		rows: billingSIMs, active: active,
		fake: &puFake{boot: "billing", ctr: map[string][2]uint64{"rmnet_data0": {1, 1}}},
	}
	env := b.fake.env()
	env.simProbe = func() puSIMProbe {
		b.probes++
		return puDetectSIMProbeWith(func(cmd string, args ...string) (string, bool) {
			switch cmd {
			case "content":
				return b.rows, true
			case "settings":
				return b.active, true
			}
			return "", false
		})
	}
	b.puEngine = newPuEngine(dir, env)
	t.Cleanup(func() {
		calReg.mu.Lock()
		delete(calReg.m, dir)
		calReg.mu.Unlock()
	})
	return b
}

func (b *billingTest) sample(t *testing.T, at time.Time) {
	t.Helper()
	if b.tick(at) == nil {
		t.Fatal(at, b.lastErr)
	}
	if err := b.persist(at); err != nil {
		t.Fatal(err)
	}
}

func billingBucket(at time.Time, sub int, fields string) string {
	return fmt.Sprintf("  ident=[{type=MOBILE, metered=true, subId=%d}] uid=-1 set=ALL tag=0x0\n    NetworkStatsHistory: bucketDuration=3600\n      st=%d %s\n", sub, at.Unix(), fields)
}

func (b *billingTest) reconcile(t *testing.T, at time.Time, buckets string) *calResult {
	t.Helper()
	c := calInstall(b.hncDir, calEnv{run: func(_ time.Duration, cmd string, args ...string) (string, error) {
		switch cmd + " " + strings.Join(args, " ") {
		case "dumpsys netstats --full":
			return "Xt stats:\n  Complete history:\n" + buckets, nil
		case "content query --uri content://telephony/siminfo":
			return b.rows, nil
		}
		return "", errors.New("命令不可用")
	}})
	c.check(at, b.puEngine)
	if c.result() == nil {
		t.Fatal("对账未执行")
	}
	return c.result()
}

type billingPanel struct {
	one, two, raw, unknown uint64
	source                 string
}

func (b *billingTest) panel(t *testing.T, at time.Time) billingPanel {
	t.Helper()
	v := b.report("cycle", at)
	if v["error"] != nil {
		t.Fatal(v["error"])
	}
	p := billingPanel{raw: v["totals"].(map[string]puRxTx)["cellular"].Total, unknown: v["unattributed_cycle_bytes"].(uint64), source: v["primary_source"].(string)}
	for _, s := range v["by_sim"].([]map[string]any) {
		switch s["slot"].(int) {
		case 1:
			p.one = s["cycle_used"].(uint64)
		case 2:
			p.two = s["cycle_used"].(uint64)
		default:
			t.Fatalf("意外卡槽 %v", s["slot"])
		}
	}
	return p
}

func TestPhoneBillingNetstatsCounters(t *testing.T) {
	const local = 2 * puGiB
	for _, tc := range []struct {
		counters string
		want     uint64
	}{
		{"rb=4096 rp=1 tb=1073741824 tp=3", puGiB + 4096},
		{"rb=4096 rp=1 tb=", local},
		{"rb=oops rp=1 tb=512 tp=3", local},
		{"rb=1 rp=1 tb=12oops tp=3", local},
		{"rb=1 tb=-1", local},
		{"rb=18446744073709551616 tb=0", local},
		{"rb=18446744073709551615 tb=2", local},
		{"rb=9223372036854775807 tb=9223372036854775807", local},
		{"rb=4096 tb=0 tb=1", local},
		{"rb=0 tb=0", 0},
		{"rb=0", 0},
		{"tb=512", 512},
		{"", 0},
	} {
		t.Run(tc.counters, func(t *testing.T) {
			b := newBillingTest(t, "prefer", "11", map[string]string{"plan_sim1_gb": "1"})
			b.sample(t, calNow.Add(-time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{local + 1, 1}
			b.sample(t, calNow)
			r := b.reconcile(t, calNow, billingBucket(calNow.Add(-time.Hour), 11, tc.counters))
			p := b.panel(t, calNow)
			alerts := b.checkAlerts(calNow)
			valid := tc.want != local
			if r.NetstatsOK != valid || (p.source == "netstats") != valid || p.one != tc.want || p.raw != local || (alerts == 1) != (tc.want >= puGiB) {
				t.Fatalf("系统来源有效=%t 报表=%+v 提醒=%d，期望卡1=%d", r.NetstatsOK, p, alerts, tc.want)
			}
		})
	}
}

func TestPhoneBillingPhysicalSubscriptions(t *testing.T) {
	const usage = 320 * mib
	for _, tc := range []struct {
		name, mode, suffix string
		physical           bool
	}{
		{"普通卡", "prefer", "", true},
		{"本地eSIM", "prefer", ", is_embedded=1, subscription_type=0", true},
		{"机会型", "prefer", ", is_opportunistic=true", false},
		{"远程卡", "prefer", ", subscription_type=REMOTE_SIM", false},
		{"云卡", "prefer", ", mcc_string=001, mnc_string=01", false},
		{"远程卡自动", "auto", ", subscription_type=1", false},
		{"越界", "prefer", ", sim_id=2", false},
		{"已拔出", "prefer", ", sim_id=-1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, tc.mode, "11", map[string]string{"plan_sim2_gb": "0.25"})
			if strings.HasPrefix(tc.suffix, ", sim_id=") {
				b.rows = strings.Replace(b.rows, ", sim_id=1", tc.suffix, 1)
			} else {
				b.rows += tc.suffix
			}
			b.sample(t, calNow)
			_, present := b.simSlots[2]
			r := b.reconcile(t, calNow, billingBucket(calNow.Add(-time.Hour), 33, fmt.Sprintf("rb=%d tb=0", usage)))
			wantSlot, wantBytes, wantAlerts := 0, uint64(0), 0
			if tc.physical {
				wantSlot, wantBytes, wantAlerts = 2, usage, 1
			}
			p := b.panel(t, calNow)
			alerts := b.checkAlerts(calNow)
			if present != tc.physical || len(r.NetstatsCellBySim) != 1 || r.NetstatsCellBySim[0].Slot != wantSlot || r.NetstatsCellBySim[0].Total != usage || p.one != 0 || p.two != wantBytes || alerts != wantAlerts {
				t.Fatalf("卡2在位=%t 系统账=%+v 报表=%+v 提醒=%d", present, r.NetstatsCellBySim, p, alerts)
			}
		})
	}
}

// 模拟热点只叠加到预览结果，不能跨过自动选源门槛或被运营商校准吞掉。
func TestPhoneBillingPreviewAfterCalibration(t *testing.T) {
	const raw = 32 * mib
	const system = 192 * mib
	const preview = 111600000
	for _, tc := range []struct {
		mode   string
		anchor bool
		want   uint64
		pct    float64
		alerts int
	}{
		{"auto", false, system, 155.4, 1},
		{"prefer", false, system, 155.4, 1},
		{"off", false, raw, 72.1, 0},
		{"prefer", true, 128 * mib, 122.1, 0},
	} {
		t.Run(fmt.Sprintf("%s_anchor_%t", tc.mode, tc.anchor), func(t *testing.T) {
			b := newBillingTest(t, tc.mode, "11", map[string]string{"plan_sim1_gb": "0.1875"})
			b.sample(t, calNow.Add(-time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{raw + 1, 1}
			b.sample(t, calNow)
			b.reconcile(t, calNow, billingBucket(calNow.Add(-time.Hour), 11, fmt.Sprintf("rb=%d tb=0", system)))
			if tc.anchor {
				if r := actionPhoneUsageSetAt(b.hncDir, map[string]string{"anchor_sim1_gb": "0.125"}, calNow); !r.OK {
					t.Fatal(r)
				}
			}
			before := b.panel(t, calNow)
			on := true
			b.env.simHotspot = func(time.Time) ([24][2]uint64, bool) {
				return [24][2]uint64{10: {preview - 100, 100}}, on
			}
			for _, period := range []string{"today", "cycle", "30d"} {
				res := b.report(period, calNow)
				row := res["by_sim"].([]map[string]any)[0]
				if tc.mode != "off" && (row["hnc_cycle_used"] != uint64(raw) || row["netstats_cycle_used"] != uint64(system)) {
					t.Errorf("%s 模拟量改变了原始计数 %+v", period, row)
				}
				if tc.anchor && row["raw_cycle_used"] != uint64(system) {
					t.Errorf("%s 模拟量改变了校准前的基数 %+v", period, row)
				}
				if res["primary_source"] != before.source || res["sim_hotspot"].(puRxTx).Total != preview ||
					row["cycle_used"] != tc.want+preview || row["used_pct"] != tc.pct ||
					row["total"] != uint64(raw+preview) || row["hotspot_total"] != uint64(preview) || row["local_rx"] != uint64(raw) {
					t.Errorf("%s 来源=%s 预览=%v，期望用量 %d 百分比 %.1f", period, res["primary_source"], row, tc.want+preview, tc.pct)
				}
			}
			alerts := b.checkAlerts(calNow)
			on = false
			after := b.panel(t, calNow)
			d, ok := puLoadDay(b.hncDir, calNow.Format("20060102"))
			if before != after || before.one != tc.want || alerts != tc.alerts || !ok || puAggSIM([]*puDay{d})[1].Rx != raw {
				t.Fatalf("开启前=%+v 关闭后=%+v 提醒=%d 日账=%+v", before, after, alerts, d)
			}
		})
	}
}

// 两个来源到达次序和显式零桶都不能改变已发生的流量归属。
func TestPhoneBillingUnknownThenDataSIM(t *testing.T) {
	for _, tc := range []struct {
		mode        string
		early, zero bool
		usage       uint64
	}{
		{"auto", false, false, puGiB},
		{"auto", true, false, puGiB},
		{"auto", false, false, 64 * mib},
		{"auto", false, false, 64*mib + 1},
		{"auto", false, true, puGiB},
		{"prefer", false, true, puGiB},
		{"prefer", false, false, puGiB},
		{"off", false, false, puGiB},
	} {
		t.Run(fmt.Sprintf("%s_early_%t_zero_%t_%d", tc.mode, tc.early, tc.zero, tc.usage), func(t *testing.T) {
			b := newBillingTest(t, tc.mode, "0", map[string]string{"plan_sim2_gb": "0.0625"})
			middle := calNow.Add(-time.Minute)
			b.sample(t, calNow.Add(-2*time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{1 + tc.usage - 123, 124}
			b.sample(t, middle)
			if p := b.panel(t, middle); p.unknown != tc.usage || p.raw != tc.usage {
				t.Fatal(p)
			}
			start := calNow.Add(-time.Hour)
			xt := billingBucket(start, 11, fmt.Sprintf("rb=%d tb=123", tc.usage-123))
			if tc.zero {
				xt += billingBucket(start, 33, "rb=0 tb=0")
			}
			if tc.early {
				b.reconcile(t, middle, xt)
			}
			b.active = "33"
			b.sample(t, calNow)
			if !tc.early {
				b.reconcile(t, calNow, xt)
			}
			p := b.panel(t, calNow)
			alerts := b.checkAlerts(calNow)
			b.puEngine = newPuEngine(b.hncDir, b.env)
			end := calNow.Add(time.Second)
			b.sample(t, end)
			after := b.panel(t, end)
			d, ok := puLoadDay(b.hncDir, calNow.Format("20060102"))
			wantOne, wantUnknown := tc.usage, uint64(0)
			if tc.mode == "off" {
				wantOne, wantUnknown = 0, tc.usage
			}
			if !ok || d.MergedBytes != 0 || puAggSIM([]*puDay{d})[0] == nil || p != after || p.raw != tc.usage || p.one != wantOne || p.unknown != wantUnknown || p.two != 0 || alerts != 0 {
				t.Fatalf("报表=%+v 重载=%+v 提醒=%d 日账=%+v", p, after, alerts, d)
			}
		})
	}
}

func TestPhoneBillingPartialWindow(t *testing.T) {
	for _, mode := range []string{"auto", "prefer", "off"} {
		for _, wifi := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s_wifi_%t", mode, wifi), func(t *testing.T) {
				b := newBillingTest(t, mode, "0", map[string]string{"plan_sim2_gb": "0.5"})
				b.fake.ctr["wlan0"] = [2]uint64{1, 1}
				start := calNow.Add(-190 * time.Minute)
				for i := 0; i <= 190; i += 5 {
					if wifi && i == 5 {
						b.fake.ctr["wlan0"] = [2]uint64{2, 1}
					}
					if i == 40 {
						b.fake.ctr["rmnet_data0"] = [2]uint64{1 + puGiB, 1}
					}
					if i == 160 {
						b.fake.ctr["rmnet_data0"] = [2]uint64{1 + puGiB + mib, 1}
					}
					if b.tick(start.Add(time.Duration(i)*time.Minute)) == nil {
						t.Fatal(i, b.lastErr)
					}
				}
				if err := b.persist(calNow); err != nil {
					t.Fatal(err)
				}
				xt := billingBucket(calNow.Add(-3*time.Hour), 11, fmt.Sprintf("rb=%d tb=0", puGiB)) +
					billingBucket(calNow.Add(-time.Hour), 33, fmt.Sprintf("rb=%d tb=0", mib))
				r := b.reconcile(t, calNow, xt)
				p := b.panel(t, calNow)
				alerts := b.checkAlerts(calNow)
				wantOne, wantTwo := uint64(puGiB), uint64(0)
				if mode == "prefer" {
					wantTwo = mib
				}
				if mode == "off" {
					wantOne = 0
				}
				if p.one != wantOne || p.two != wantTwo || p.unknown != puGiB+mib || p.raw != puGiB+mib || alerts != 0 {
					t.Fatalf("报表=%+v 提醒=%d 窗口=%v 证据=%+v", p, alerts, time.Unix(r.WindowStart, 0), r.NetstatsCellBySim)
				}
			})
		}
	}
}

func TestPhoneBillingSIMTransition(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		minute                   int
		change, newIface, reload bool
	}{
		{"同卡", 1, false, false, false},
		{"同接口第1分钟", 1, true, false, false},
		{"同接口第4分钟", 4, true, false, false},
		{"同接口第5分钟", 5, true, false, false},
		{"换接口", 1, true, true, false},
		{"重载", 1, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "off", "11", map[string]string{"plan_sim1_gb": "0.5"})
			b.fake.route = "rmnet_data0"
			b.sample(t, calNow)
			if tc.change {
				b.active = "33"
			}
			if tc.reload {
				b.puEngine = newPuEngine(b.hncDir, b.env)
			}
			for i := 1; i <= 5; i++ {
				if i == tc.minute {
					b.fake.ctr["rmnet_data0"] = [2]uint64{1, 1 + puGiB}
					if tc.newIface {
						delete(b.fake.ctr, "rmnet_data0")
						b.fake.route = "rmnet_data1"
						b.fake.ctr[b.fake.route] = [2]uint64{0, puGiB}
					}
				}
				at := calNow.Add(time.Duration(i) * time.Minute)
				b.sample(t, at)
				b.checkAlerts(at)
			}
			end := calNow.Add(5 * time.Minute)
			p := b.panel(t, end)
			wantOne, wantUnknown, wantAlerts := uint64(puGiB), uint64(0), 1
			if tc.change {
				wantOne, wantUnknown, wantAlerts = 0, puGiB, 0
			}
			if p.raw != puGiB || p.one != wantOne || p.two != 0 || p.unknown != wantUnknown || len(b.fake.alrts) != wantAlerts || b.probes > 3 {
				t.Fatalf("报表=%+v 提醒=%d 探测=%d", p, len(b.fake.alrts), b.probes)
			}
			if tc.change {
				v := b.fake.ctr[b.fake.route]
				v[0] += mib
				b.fake.ctr[b.fake.route] = v
				at := end.Add(time.Minute)
				b.sample(t, at)
				if after := b.panel(t, at); after.two != mib || after.unknown != puGiB || after.raw != puGiB+mib {
					t.Fatal(after)
				}
			}
		})
	}
}

// 即使一整月只有一张卡有系统流量，也不能用时间错位、仅部分有量或早于新增量的证据归并。
func TestPhoneBillingUnknownNeedsCoverage(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hours       int
		evidence    uint64
		other, late bool
	}{
		{"错时", 2, 32 * mib, false, false},
		{"不足", 1, 16 * mib, false, false},
		{"另一卡有量", 1, 32 * mib, true, false},
		{"对账后又有量", 1, 64 * mib, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "auto", "0", map[string]string{"plan_sim2_gb": "0.025"})
			b.sample(t, calNow.Add(-3*time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{1 + 32*mib, 1}
			at := calNow.Add(-2 * time.Minute)
			b.sample(t, at)
			xt := billingBucket(calNow.Add(-time.Duration(tc.hours)*time.Hour), 33, fmt.Sprintf("rb=%d", tc.evidence))
			if tc.other {
				xt += billingBucket(calNow.Add(-2*time.Hour), 11, "rb=1")
			}
			b.reconcile(t, at, xt)
			if tc.late {
				if p := b.panel(t, at); p.two != 32*mib || p.unknown != 0 {
					t.Errorf("完整覆盖未归并 %+v", p)
				}
				b.fake.ctr["rmnet_data0"] = [2]uint64{1 + 33*mib, 1}
				b.sample(t, calNow.Add(-time.Minute))
			}
			p := b.panel(t, calNow)
			if n := b.checkAlerts(calNow); p.unknown != p.raw || p.two != 0 || n != 0 {
				t.Fatalf("报表=%+v 提醒=%d", p, n)
			}
		})
	}
}

// 跨整点差分需要两侧的系统桶都在，且未归属总量不能重复借用同一桶。
func TestPhoneBillingAcrossHours(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second uint64
		want          uint64
	}{
		{"连续", 16 * mib, 16 * mib, 32 * mib},
		{"后半段缺桶", 32 * mib, 0, 0},
		{"前半段缺桶", 0, 32 * mib, 0},
		{"总量不足", 16 * mib, 15 * mib, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "auto", "0", map[string]string{"plan_sim1_gb": "0.025"})
			b.sample(t, calNow.Add(-61*time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{1 + 32*mib, 1}
			b.sample(t, calNow.Add(-59*time.Minute))
			xt := billingBucket(calNow.Add(-2*time.Hour), 11, fmt.Sprintf("rb=%d", tc.first)) +
				billingBucket(calNow.Add(-time.Hour), 11, fmt.Sprintf("rb=%d", tc.second))
			b.reconcile(t, calNow, xt)
			p := b.panel(t, calNow)
			if n := b.checkAlerts(calNow); p.one != tc.want || p.raw != 32*mib || p.unknown != p.raw-tc.want || (n == 1) != (tc.want != 0) {
				t.Fatalf("报表=%+v 提醒=%d", p, n)
			}
		})
	}
}

func TestPhoneBillingRouteChangeBeforeTraffic(t *testing.T) {
	b := newBillingTest(t, "off", "11", map[string]string{"plan_sim1_gb": "0.5"})
	b.fake.route = "rmnet_data0"
	b.sample(t, calNow)
	b.active = "33"
	b.fake.route = "rmnet_data1"
	b.fake.ctr[b.fake.route] = [2]uint64{}
	b.sample(t, calNow.Add(time.Minute))
	b.fake.ctr[b.fake.route] = [2]uint64{puGiB, 0}
	at := calNow.Add(2 * time.Minute)
	b.sample(t, at)
	if p := b.panel(t, at); p.one != 0 || p.two != puGiB || p.unknown != 0 || b.checkAlerts(at) != 0 {
		t.Fatalf("切换时无增量，下一段应归新卡 %+v", p)
	}
}

func TestPhoneBillingExcludedActiveSub(t *testing.T) {
	b := newBillingTest(t, "prefer", "33", map[string]string{"plan_sim1_gb": "0.5", "plan_sim2_gb": "0.5"})
	b.rows += ", is_opportunistic=1"
	b.sample(t, calNow.Add(-time.Minute))
	b.fake.ctr["rmnet_data0"] = [2]uint64{1 + puGiB, 1}
	b.sample(t, calNow)
	b.reconcile(t, calNow, billingBucket(calNow.Add(-time.Hour), 33, fmt.Sprintf("rb=%d", puGiB)))
	if p := b.panel(t, calNow); p.one != 0 || p.two != 0 || p.unknown != puGiB || b.checkAlerts(calNow) != 0 {
		t.Fatalf("已排除订阅被计入在位卡 %+v", p)
	}
}

func TestPhoneBillingSingleModemContentFallback(t *testing.T) {
	subs := calQuerySubs(func(_ time.Duration, cmd string, args ...string) (string, error) {
		if cmd == "dumpsys" {
			return "SubscriptionManagerService:\n  Active modem count=1\n", nil
		}
		return billingSIMs, nil
	})
	if slot, _, _ := calMapSlot(nsIdent{SubID: 33}, subs); slot != 0 {
		t.Fatalf("单卡硬件出现卡%d", slot)
	}
	if slot, _, _ := calMapSlot(nsIdent{SubID: 11}, subs); slot != 1 {
		t.Fatalf("物理卡无法识别，卡槽=%d", slot)
	}
}

// 升级前的日账只记录已归并总量。即使该卡还有独立的正常流量，也不能在套餐中再收整笔。
func TestPhoneBillingLegacyMerged(t *testing.T) {
	for _, mode := range []string{"auto", "prefer", "off"} {
		for _, known := range []uint64{0, 32 * mib} {
			t.Run(fmt.Sprintf("%s_%d", mode, known), func(t *testing.T) {
				b := newBillingTest(t, mode, "33", map[string]string{"plan_sim2_gb": "0.5"})
				d := newPuDay(calNow.Format("20060102"))
				d.MergedSlot, d.MergedBytes = 2, puGiB
				d.Cell["2|Beta"] = [2]uint64{puGiB - 123, known + 123}
				d.LocalSIM["2|Beta"] = d.Cell["2|Beta"]
				if err := puSaveDay(b.hncDir, d); err != nil {
					t.Fatal(err)
				}
				b.sample(t, calNow)
				b.reconcile(t, calNow, billingBucket(calNow.Add(-time.Hour), 11, fmt.Sprintf("rb=%d", puGiB)))
				want1 := uint64(puGiB)
				if mode == "off" {
					want1 = 0
				}
				p := b.panel(t, calNow)
				if n := b.checkAlerts(calNow); p.raw != puGiB+known || p.two != known || p.one != want1 || p.unknown != puGiB || n != 0 {
					t.Fatalf("旧账被重复计费 %+v 提醒=%d", p, n)
				}
				if after, ok := puLoadDay(b.hncDir, d.Date); !ok || after.Cell["2|Beta"] != d.Cell["2|Beta"] || after.MergedBytes != puGiB {
					t.Fatal("改写了原日账")
				}
			})
		}
	}
}

func TestPhoneBillingLegacyAnchorCut(t *testing.T) {
	b := newBillingTest(t, "off", "33", map[string]string{"plan_sim2_gb": "0.5"})
	d := newPuDay(calNow.Format("20060102"))
	d.MergedSlot, d.MergedBytes = 2, puGiB
	d.Cell["2|Beta"] = [2]uint64{puGiB, 32 * mib}
	if err := puSaveDay(b.hncDir, d); err != nil {
		t.Fatal(err)
	}
	b.sample(t, calNow)
	if r := actionPhoneUsageSetAt(b.hncDir, map[string]string{"anchor_sim2_gb": "0.125"}, calNow); !r.OK {
		t.Fatal(r)
	}
	b.fake.ctr["rmnet_data0"] = [2]uint64{1 + 16*mib, 1}
	at := calNow.Add(time.Minute)
	b.sample(t, at)
	if p := b.panel(t, at); p.two != 144*mib || p.unknown != puGiB || b.checkAlerts(at) != 0 {
		t.Fatalf("校准后新增量口径错误 %+v", p)
	}
}

// 部分旧版只返回整型 mnc。明确的三卡硬件也必须与双卡共用同一套槽位边界。
func TestPhoneBillingContentHardwareAndPLMN(t *testing.T) {
	rows := "Row: 0 _id=11, sim_id=0, mcc_string=460, mnc=1\nRow: 1 _id=33, sim_id=1, mcc=460, mnc_string=11\nRow: 2 _id=55, sim_id=2, carrier_name=Gamma"
	const isub = "SubscriptionManagerService:\n  Active modem count=3\n  multisim.config=tsts\n"
	commands := func(cmd string, args ...string) (string, bool) {
		switch cmd {
		case "dumpsys":
			return isub, true
		case "content":
			return rows, true
		case "settings":
			return "55", true
		}
		return "", false
	}
	probe := puDetectSIMProbeWith(commands)
	subs := calQuerySubs(func(_ time.Duration, cmd string, args ...string) (string, error) {
		out, _ := commands(cmd, args...)
		return out, nil
	})
	if probe.MaxSlots != 3 || probe.Active.Slot != 3 || len(probe.Slots) != 3 {
		t.Errorf("明确三卡硬件的默认数据卡有误 %+v", probe)
	}
	for id, want := range map[nsIdent]int{{SubID: 55}: 3, {SubID: -1, Subscriber: "460011"}: 1, {SubID: -1, Subscriber: "460110"}: 2} {
		if got, _, _ := calMapSlot(id, subs); got != want {
			t.Errorf("订阅 %+v 对应卡%d，实际为卡%d", id, want, got)
		}
	}
}
