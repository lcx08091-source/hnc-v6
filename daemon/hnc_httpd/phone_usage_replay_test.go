package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPhoneReplaySubscriptionEvidence(t *testing.T) {
	const slot1 = "[SubscriptionInfo: id=11 simSlotIndex=0 carrierName=Alpha]\n"
	const slot2 = "[SubscriptionInfo: id=33 simSlotIndex=1 carrierName=Beta]\n"
	const base = "Active modem count=2\ndefaultDataSubId=11\n"
	const other = "activeDataSubId=33\n"
	for _, tc := range []struct {
		name, isub, registry, rows, active, alpha string
		want                                      int
	}{
		{"原生切卡", base + other + slot1 + slot2, "", "", "", "", 2},
		{"回退活动订阅冲突", base + other, "mActiveDataSubId=11", billingSIMs, "", "", 0},
		{"活动订阅冲突", base + other + slot1 + slot2, "mActiveDataSubId=11", "", "", "", 0},
		{"活动订阅唯一连接", base + other + slot1 + slot2, "mActiveDataSubId=11\nPhone Id=0\n mSubId=11\n mDataConnectionState=2", "", "", "", 1},
		{"历史日志不得覆盖", base + slot1 + slot2 + "Local logs:\nactiveDataSubId=33", "", "", "", "", 1},
		{"排除后不借运营商名", "", "", "Row: 0 _id=11, sim_id=-1", "", "Alpha", 0},
		{"回退注册表排除", base, "mActiveDataSubId=33", billingSIMs + ", is_opportunistic=true", "11", "Alpha", 0},
		{"不得由回退复活已排除的订阅", base + "activeDataSubId=11\n[SubscriptionInfo: id=11 simSlotIndex=0 isOpportunistic=true]", "", billingSIMs, "11", "", 0},
		{"逻辑映射指向另一个槽", base + "activeDataSubId=11\nLogical SIM slot 1: subId=11\n" + slot1, "", "", "", "", 0},
		{"原生排除", base + other + slot1 + "[SubscriptionInfo: id=33 simSlotIndex=1 isOpportunistic=true]", "", "", "", "", 0},
		{"已拔出", base + other + slot1 + "[SubscriptionInfo: id=33 simSlotIndex=-1]", "", "", "", "", 0},
		{"逻辑槽不能借用在位卡", base + other + "Logical SIM slot 0: subId=33\n" + slot1, "", "", "", "", 0},
		{"同订阅双槽", base + other + slot1 + slot2 + "[SubscriptionInfo: id=33 simSlotIndex=0]", "", "", "", "", 0},
		{"同槽双订阅", base + other + slot1 + slot2 + "[SubscriptionInfo: id=55 simSlotIndex=1]", "", "", "", "", 0},
		{"同槽可消歧", base + other + "Logical SIM slot 1: subId=33\n" + slot1 + slot2 + "[SubscriptionInfo: id=55 simSlotIndex=1]", "", "", "", "", 2},
		{"无效订阅号", base + "activeDataSubId=2147483647\n" + slot1 + "[SubscriptionInfo: id=2147483647 simSlotIndex=1]", "", "", "", "", 1},
		{"注册表活动卡优先", base, "mActiveDataSubId=33", billingSIMs, "11", "", 2},
		{"注册表卡号不符", slot1 + slot2, "Phone Id=0\n mSubId=33\n mDataConnectionState=2", "", "", "", 0},
		{"回退双卡缺名称", "", "", billingSIMs, "", ",Beta", 0},
		{"回退缺订阅", "", "", "Row: 0 _id=11, sim_id=0", "33", "Alpha", 0},
		{"回退同订阅双槽", "", "", billingSIMs + "\nRow: 2 _id=33, sim_id=0", "33", "", 0},
		{"回退同槽双订阅", "", "", billingSIMs + "\nRow: 2 _id=55, sim_id=1", "33", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "off", "", map[string]string{"plan_sim1_gb": "0.5", "plan_sim2_gb": "0.5"})
			b.env.simProbe = func() puSIMProbe {
				return puDetectSIMProbeWith(func(cmd string, args ...string) (string, bool) {
					out := map[string]string{"dumpsys isub": tc.isub, "dumpsys telephony.registry": tc.registry, "settings get": tc.active, "content query": tc.rows, "getprop gsm.sim.operator.alpha": tc.alpha}[cmd+" "+args[0]]
					return out, out != ""
				})
			}
			b.sample(t, calNow.Add(-time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{puGiB + 1, 1}
			b.sample(t, calNow)
			got := b.panel(t, calNow)
			if n := b.checkAlerts(calNow); got.raw != puGiB || []uint64{got.unknown, got.one, got.two}[tc.want] != puGiB || (n == 1) != (tc.want > 0) {
				t.Fatalf("期望归属卡槽 %d，实际 %+v，提醒 %d", tc.want, got, n)
			}
		})
	}
}

func TestPhoneReplayHotSwap(t *testing.T) {
	for _, tc := range []struct {
		name, before, after, next string
		slot                      int
	}{
		{"单卡增插", strings.Split(billingSIMs, "\n")[0], billingSIMs, "33", 2},
		{"同槽换卡", strings.Split(billingSIMs, "\n")[0], "Row: 0 _id=88, sim_id=0, carrier_name=Alpha", "88", 1},
		{"原卡换槽", strings.Split(billingSIMs, "\n")[0], "Row: 0 _id=11, sim_id=1, carrier_name=Alpha", "11", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "off", "11", map[string]string{"plan_sim1_gb": "0.5"})
			b.rows = tc.before
			b.sample(t, calNow.Add(-time.Minute))
			b.rows, b.active = tc.after, tc.next
			b.fake.ctr["rmnet_data0"] = [2]uint64{puGiB + 1, 1}
			b.sample(t, calNow)
			part := b.panel(t, calNow)
			n := b.checkAlerts(calNow)
			b.puEngine = newPuEngine(b.hncDir, b.env)
			at := calNow.Add(time.Minute)
			b.fake.ctr["rmnet_data0"] = [2]uint64{puGiB + 1, mib + 1}
			b.sample(t, at)
			final := b.panel(t, at)
			if part.unknown != puGiB || n != 0 || final.unknown != puGiB || final.raw != puGiB+mib || []uint64{0, final.one, final.two}[tc.slot] != mib {
				t.Fatalf("切换窗口 %+v，提醒 %d，重启后 %+v", part, n, final)
			}
		})
	}
}

func TestPhoneReplayStaleSubscription(t *testing.T) {
	b := newBillingTest(t, "prefer", "11", map[string]string{"plan_sim1_gb": "0.5", "plan_sim2_gb": "0.5"})
	b.sample(t, calNow.Add(-time.Minute))
	start := calNow.Add(-time.Hour)
	b.reconcile(t, calNow, billingBucket(start, 11, "rb=1073741824")+billingBucket(start, 33, "rb=1048576"))
	if got := b.panel(t, calNow); got.one != puGiB || got.two != mib {
		t.Fatal(got)
	}
	b.rows = strings.Replace(b.rows, "_id=11", "_id=88", 1)
	b.active = "88"
	at := calNow.Add(5 * time.Minute)
	b.sample(t, at)
	got := b.panel(t, at)
	if n := b.checkAlerts(at); got.one != 0 || got.two != mib || n != 0 {
		t.Fatalf("旧订阅系统账套到新卡 %+v，提醒 %d", got, n)
	}
}

func TestPhoneReplayNetworkStats(t *testing.T) {
	start := calNow.Add(-time.Hour)
	one := billingBucket(start, 11, "rb=671088640 tb=0")
	cut := strings.Index(one, "      st=")
	for _, tc := range []struct {
		name, dump string
		want       uint64
	}{
		{"整段重复", one + "Xt stats:\n  Complete history:\n" + one, 640 * mib},
		{"同桶重复", one + one[cut:], 640 * mib},
		{"不同时段", one + billingBucket(start.Add(-time.Hour), 11, "rb=671088640"), 1280 * mib},
		{"不同网络标志", one + strings.Replace(one, "subId=11", "defaultNetwork=false, subId=11", 1), 1280 * mib},
		{"冲突桶", one + strings.Replace(one[cut:], "671088640", "671088641", 1), mib},
		{"错误桶时长", strings.Replace(one, "3600", "3600oops", 1), mib},
		{"空历史", one[:cut], mib},
		{"仅旧账期", billingBucket(calCycle.Add(-time.Hour), 11, "rb=671088640"), mib},
		{"仅未来", billingBucket(calNow.Add(time.Hour), 11, "rb=671088640"), mib},
		{"跨期非空桶", billingBucket(calCycle.Add(-time.Minute*30), 11, "rb=2147483648"), mib},
		{"跨期空桶", billingBucket(calCycle.Add(-time.Minute*30), 11, "rb=0") + one, 640 * mib},
		{"混合订阅", strings.Replace(one, "subId=11}", "subId=11},{type=MOBILE, metered=true, subId=33}", 1), mib},
		{"同卡多个网络", strings.Replace(one, "subId=11}", "subId=11},{type=MOBILE, metered=true, subId=11}", 1), 640 * mib},
		{"错误订阅", strings.Replace(one, "subId=11", "subId=11oops", 1), mib},
		{"重复订阅", strings.Replace(one, "subId=11", "subId=11, subId=33", 1), mib},
		{"调试副本", one + strings.Replace(one, "set=ALL", "set=1001", 1), 640 * mib},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "prefer", "11", map[string]string{"plan_sim1_gb": "1"})
			b.sample(t, calNow.Add(-time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{mib + 1, 1}
			b.sample(t, calNow)
			b.reconcile(t, calNow, tc.dump)
			got := b.panel(t, calNow)
			if n := b.checkAlerts(calNow); got.one != tc.want || got.two != 0 || got.raw != mib || (n == 1) != (tc.want >= puGiB) {
				t.Fatalf("期望卡1 %d，实际 %+v，提醒 %d", tc.want, got, n)
			}
		})
	}
}

func TestPhoneReplayInterruptedCheckpoint(t *testing.T) {
	for _, fault := range []string{"残缺计数", "空计数", "旧基线", "缺失日账", "丢失接口"} {
		t.Run(fault, func(t *testing.T) {
			b := newBillingTest(t, "off", "11", map[string]string{"plan_sim1_gb": "1"})
			const iface = "rmnet_data0"
			b.fake.ctr["lo"] = [2]uint64{4, 5}
			b.fake.ctr[iface] = [2]uint64{2 * puGiB, 1}
			b.sample(t, calNow.Add(-3*time.Minute))
			path := puStatePath(b.hncDir)
			first := readFileStr(path)
			b.fake.ctr[iface] = [2]uint64{2*puGiB + 640*mib, 1}
			b.sample(t, calNow.Add(-2*time.Minute))
			latest := readFileStr(path)
			switch fault {
			case "残缺计数", "空计数":
				var s map[string]any
				if err := json.Unmarshal([]byte(latest), &s); err != nil {
					t.Fatal(err)
				}
				c := s["counters"].(map[string]any)
				if fault == "残缺计数" {
					delete(c[iface].(map[string]any), "rx")
				} else {
					clear(c)
				}
				raw, err := json.Marshal(s)
				if err != nil {
					t.Fatal(err)
				}
				writeFileT(t, path, string(raw))
				b.puEngine = newPuEngine(b.hncDir, b.env)
				at := calNow.Add(-time.Minute)
				if b.tick(at) != nil || b.checkAlerts(at) != 0 || readFileStr(path) != string(raw) {
					t.Fatal("残缺检查点被当作零基线")
				}
				writeFileT(t, path, latest)
			case "旧基线":
				writeFileT(t, path, first)
			case "缺失日账":
				if err := os.Remove(puDayPath(b.hncDir, calNow.Format("20060102"))); err != nil {
					t.Fatal(err)
				}
			case "丢失接口":
				delete(b.fake.ctr, iface)
				b.sample(t, calNow.Add(-time.Minute))
				b.fake.ctr[iface] = [2]uint64{2*puGiB + 640*mib, 1}
			}
			b.puEngine = newPuEngine(b.hncDir, b.env)
			b.sample(t, calNow)
			b.fake.ctr[iface] = [2]uint64{2*puGiB + 641*mib, 1}
			at := calNow.Add(time.Minute)
			b.sample(t, at)
			b.puEngine = newPuEngine(b.hncDir, b.env)
			if fault == "缺失日账" {
				r := b.report("cycle", at)
				if r["sources"].(map[string]any)["history_incomplete"] != true {
					t.Fatalf("丢失过的非空日被当作全量 %+v", r["sources"])
				}
				return
			}
			if got := b.panel(t, at); got.raw != 641*mib || got.one != 641*mib || b.checkAlerts(at) != 0 {
				t.Fatalf("应为 641 MiB，实际 %+v", got)
			}
		})
	}
}

func TestPhoneReplayCrossCycleAnchor(t *testing.T) {
	dir, f := clockTestDir(t), ledgerPhone()
	mono, boot, _ := ledgerClocks(t)
	p := newPuEngine(dir, f.env())
	start := calCycle.Add(-5 * time.Minute)
	if p.tick(start) == nil {
		t.Fatal(p.lastErr)
	}
	*mono += time.Minute
	*boot += 20 * time.Minute
	at := start.Add(20 * time.Minute)
	f.ctr[f.route] = [2]uint64{10 + 2*puGiB, 7}
	if p.tick(at) == nil {
		t.Fatal(p.lastErr)
	}
	p.flush(at)
	if r := actionPhoneUsageSetAt(dir, map[string]string{"use_netstats": "off", "plan_sim1_gb": "1", "anchor_sim1_gb": "0.25"}, at); !r.OK {
		t.Fatal(r)
	}
	if n := p.checkAlerts(at); n != 0 {
		t.Fatal("跨期增量触发提醒")
	}
	*mono += time.Minute
	*boot += time.Minute
	at = at.Add(time.Minute)
	f.ctr[f.route] = [2]uint64{10 + 3*puGiB, 7}
	if p.tick(at) == nil {
		t.Fatal(p.lastErr)
	}
	p.flush(at)
	p = newPuEngine(dir, p.env)
	pan := p.report("cycle", at)["by_sim"].([]map[string]any)
	n := p.checkAlerts(at)
	if pan[0]["cycle_used"] != uint64(1280*mib) || n != 1 || f.alrts[0].Extra["used_bytes"] != uint64(1280*mib) || p.checkAlerts(at) != 0 {
		t.Fatalf("校准后 1280 MiB 应提醒一次。面板 %+v，提醒 %+v", pan, f.alrts)
	}
}

func TestPhoneReplayPhysicalCycle(t *testing.T) {
	for _, tc := range []struct {
		name, rows, next string
		sub              int
		want1, want2     uint64
	}{
		{"换槽", "Row: 0 _id=33, sim_id=0, carrier_name=Beta\nRow: 1 _id=11, sim_id=1, carrier_name=Alpha", "11", 11, 640 * mib, 8 * mib},
		{"同槽新订阅", "Row: 0 _id=88, sim_id=0, carrier_name=Alpha\nRow: 1 _id=33, sim_id=1, carrier_name=Beta", "88", 88, 648 * mib, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "prefer", "11", map[string]string{"plan_sim1_gb": "1", "plan_sim2_gb": "0.5"})
			start := calNow.Add(-10 * time.Minute)
			b.sample(t, start)
			b.fake.ctr["rmnet_data0"] = [2]uint64{640*mib + 1, 1}
			b.sample(t, start.Add(time.Minute))
			b.rows, b.active = tc.rows, tc.next
			b.sample(t, start.Add(6*time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{640*mib + 1, 8*mib + 1}
			b.sample(t, calNow)
			b.puEngine = newPuEngine(b.hncDir, b.env)
			b.sample(t, calNow)
			rb := "rb=8388608"
			if tc.sub == 11 {
				rb = "rb=679477248"
			}
			b.reconcile(t, calNow, billingBucket(calNow.Add(-time.Hour), tc.sub, rb))
			p := b.panel(t, calNow)
			sources := b.report("today", calNow)["sources"].(map[string]any)
			if n := b.checkAlerts(calNow); p.one != tc.want1 || p.two != tc.want2 || p.raw != 648*mib || n != 0 || !strings.Contains(fmt.Sprint(sources["history_note"]), "换") {
				t.Fatalf("换卡前后的物理槽账未保留 %+v，提醒 %d，来源 %+v", p, n, sources)
			}
		})
	}
}

func TestPhoneReplaySubscriptionReuse(t *testing.T) {
	for _, tc := range []struct {
		name, ident, rows string
		want              uint64
	}{
		{"正常", "subscriberId=460001..., subId=11", "", puGiB},
		{"号码复用", "subscriberId=460009..., subId=11", "", 0},
		{"旧版已拔出", "subscriberId=460009...", "\nRow: 2 _id=88, sim_id=-1, imsi=460009111111", 0},
		{"旧版同前缀", "subscriberId=460001...", "\nRow: 2 _id=88, sim_id=-1, imsi=460001999999", 0},
		{"旧版前缀过短", "subscriberId=46...", "", 0},
		{"旧版有效前缀", "subscriberId=460001...", "", puGiB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "prefer", "11", map[string]string{"plan_sim1_gb": "0.5"})
			b.rows = strings.Replace(billingSIMs, "_id=11", "_id=11, imsi=460001111111", 1) + tc.rows
			b.sample(t, calNow)
			xt := strings.Replace(billingBucket(calNow.Add(-time.Hour), 11, "rb=1073741824"), "subId=11", tc.ident, 1)
			r := b.reconcile(t, calNow, xt)
			p := b.panel(t, calNow)
			if n := b.checkAlerts(calNow); p.one != tc.want || p.two != 0 || r.NetstatsCellTotal != puGiB || (n == 1) != (tc.want > 0) {
				t.Fatalf("同号及前缀证据错配 %+v，提醒 %d，期望 %d", p, n, tc.want)
			}
		})
	}
}

func TestPhoneReplayAnchorBucket(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
		want   uint64
	}{
		{"整桶在后", time.Hour, 1280 * mib},
		{"整桶在前", 0, 256 * mib},
		{"桶跨校准", 30 * time.Minute, 264 * mib},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "prefer", "11", map[string]string{"plan_sim1_gb": "0.5"})
			mono := fakeMono(t)
			at := calNow.Add(-tc.offset)
			b.sample(t, at)
			if ar := actionPhoneUsageSetAt(b.hncDir, map[string]string{"anchor_sim1_gb": "0.25"}, at); !ar.OK {
				t.Fatal(ar)
			}
			*mono += tc.offset
			b.fake.ctr["rmnet_data0"] = [2]uint64{8*mib + 1, 1}
			b.sample(t, calNow)
			b.reconcile(t, calNow, billingBucket(calNow.Add(-time.Hour), 11, "rb=1073741824"))
			p := b.panel(t, calNow)
			if n := b.checkAlerts(calNow); p.one != tc.want || (n == 1) != (tc.want >= puGiB) {
				t.Fatalf("校准点 %v，期望 %d，实际 %+v，提醒 %d", at, tc.want, p, n)
			}
		})
	}
}

func TestPhoneReplayEvidenceNotReusable(t *testing.T) {
	const raw = 32 * mib
	for _, tc := range []struct {
		name     string
		first    string
		evidence uint64
		resolved bool
	}{
		{"仅覆盖已知量", "11", raw, false},
		{"足额覆盖", "11", raw * 2, true},
		{"另一槽也有本机实测量", "33", raw * 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "auto", tc.first, map[string]string{"plan_sim1_gb": "0.0625"})
			b.sample(t, calNow.Add(-5*time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{raw + 1, 1}
			b.sample(t, calNow.Add(-4*time.Minute))
			b.active = "0"
			b.fake.ctr["rmnet_data0"] = [2]uint64{raw*2 + 1, 1}
			b.sample(t, calNow.Add(-3*time.Minute))
			xt := billingBucket(calNow.Add(-time.Hour), 11, fmt.Sprintf("rb=%d", tc.evidence))
			if tc.first == "11" {
				xt += billingBucket(calNow.Add(-2*time.Hour), 11, fmt.Sprintf("rb=%d", raw))
			}
			b.reconcile(t, calNow, xt)
			p := b.panel(t, calNow)
			if n := b.checkAlerts(calNow); (p.unknown == 0) != tc.resolved || p.raw != raw*2 || (n == 1) != tc.resolved {
				t.Fatalf("本小时 %d，实际 %+v，提醒 %d", tc.evidence, p, n)
			}
		})
	}
}

func TestPhoneReplayCoverageLostAndRestored(t *testing.T) {
	dir, f := clockTestDir(t), ledgerPhone()
	mono := fakeMono(t)
	p := newPuEngine(dir, f.env())
	for minute := 0; minute < 4; minute++ {
		at := calCycle.Add(time.Duration(minute) * time.Minute)
		if minute == 2 {
			if err := os.Remove(puDayPath(dir, "20260901")); err != nil {
				t.Fatal(err)
			}
			p = newPuEngine(dir, f.env())
		}
		*mono = time.Hour + at.Sub(calCycle)
		f.ctr[f.route] = [2]uint64{10 + uint64(minute)*mib, 7}
		if p.tick(at) == nil {
			t.Fatal(p.lastErr)
		}
		p.flush(at)
		r := newPuEngine(dir, p.env).report("cycle", at)
		missing := r["sources"].(map[string]any)["history_incomplete"] == true
		if missing != (minute >= 2) {
			t.Errorf("第 %d 分钟覆盖提示不符 %+v", minute, r["sources"])
		}
	}
}

func TestPhoneReplayUnknownToKnown(t *testing.T) {
	for _, active := range []string{"0", "55"} {
		t.Run(active, func(t *testing.T) {
			b := newBillingTest(t, "off", active, map[string]string{"plan_sim1_gb": "0.5"})
			b.sample(t, calNow.Add(-time.Minute))
			b.active = "11"
			b.fake.ctr["rmnet_data0"] = [2]uint64{puGiB + 1, 1}
			b.sample(t, calNow)
			p, n := b.panel(t, calNow), b.checkAlerts(calNow)
			if active == "55" && (p.unknown != puGiB || p.one != 0 || n != 0) || active == "0" && (p.one != puGiB || p.unknown != 0 || n != 1) {
				t.Fatalf("原活动订阅 %s，现订阅 11，实际 %+v，提醒 %d", active, p, n)
			}
		})
	}
}

func TestPhoneReplayMissingAcrossCycle(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprint("ifindex=", known), func(t *testing.T) {
			dir, f := clockTestDir(t), ledgerPhone()
			mono := fakeMono(t)
			cfg := map[string]string{"plan_sim1_gb": "0.5", "use_netstats": "off"}
			start := calCycle.Add(-15 * time.Minute)
			if r := actionPhoneUsageSetAt(dir, cfg, start); !r.OK {
				t.Fatal(r)
			}
			env := f.env()
			if known {
				env.ifindex = func(string) int { return 42 }
			}
			p := newPuEngine(dir, env)
			for minute := 0; minute <= 20; minute++ {
				at := start.Add(time.Duration(minute) * time.Minute)
				*mono = time.Hour + at.Sub(start)
				switch minute {
				case 0:
					f.ctr[f.route] = [2]uint64{2 * puGiB, 7}
				case 1:
					delete(f.ctr, f.route)
				case 19:
					p = newPuEngine(dir, env)
				case 20:
					f.ctr[f.route] = [2]uint64{3 * puGiB, 7}
				}
				if p.tick(at) == nil {
					t.Fatal(p.lastErr)
				}
				p.flush(at)
			}
			at := start.Add(20 * time.Minute)
			r := p.report("cycle", at)
			raw := r["totals"].(map[string]puRxTx)["cellular"].Total
			n := p.checkAlerts(at)
			if raw != puGiB || r["sources"].(map[string]any)["date_uncertain"] != true || n != 0 {
				t.Fatalf("跨期应显示 1 GiB 但不作提醒，实际 %d，提醒 %d，状态 %+v", raw, n, r["sources"])
			}
		})
	}
}

func TestPhoneReplayNoCoverage(t *testing.T) {
	dir, f := clockTestDir(t), ledgerPhone()
	d := newPuDay("20260930")
	d.Cell["1|A"] = [2]uint64{mib, 0}
	if err := puSaveDay(dir, d); err != nil {
		t.Fatal(err)
	}
	r := newPuEngine(dir, f.env()).report("cycle", calNow)
	if r["sources"].(map[string]any)["history_incomplete"] != true {
		t.Fatalf("缺少采样覆盖记录的旧账未提示 %+v", r["sources"])
	}
}

func TestPhoneReplaySubscriberPrivacy(t *testing.T) {
	const synthetic = "460001123456789"
	b := newBillingTest(t, "prefer", "11", map[string]string{"plan_sim1_gb": "0.5"})
	b.rows = strings.Replace(b.rows, "_id=11", "_id=11, imsi="+synthetic, 1)
	b.sample(t, calNow.Add(-time.Minute))
	b.fake.ctr["rmnet_data0"] = [2]uint64{1 + mib, 1}
	b.sample(t, calNow)
	xt := strings.Replace(billingBucket(calNow.Add(-time.Hour), 11, "rb=1048576"), "subId=11", "subscriberId="+synthetic+", subId=11", 1)
	b.reconcile(t, calNow, xt)
	r, err := json.Marshal(b.report("cycle", calNow))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(r), synthetic) || strings.Contains(readFileStr(puDayPath(b.hncDir, "20260930")), synthetic) || strings.Contains(readFileStr(puStatePath(b.hncDir)), synthetic) {
		t.Fatal("完整用户标识进入报表或账单文件")
	}
}

func TestPhoneReplayNativeExclusion(t *testing.T) {
	subs := calQuerySubs(func(_ time.Duration, cmd string, args ...string) (string, error) {
		if cmd == "dumpsys" {
			return "[SubscriptionInfo: id=11 simSlotIndex=0 isOpportunistic=true]", nil
		}
		return billingSIMs, nil
	})
	if slot, _, _ := calMapSlot(nsIdent{SubID: 11}, subs); slot != 0 {
		t.Fatalf("回退覆盖原生排除，归到卡%d", slot)
	}
	if slot, _, _ := calMapSlot(nsIdent{SubID: 33}, subs); slot != 2 {
		t.Fatalf("有效的另一张卡被排除，归到卡%d", slot)
	}
}
