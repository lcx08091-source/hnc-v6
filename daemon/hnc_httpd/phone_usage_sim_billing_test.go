package main

import (
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func TestPhoneBillingMissingAtCycleStart(t *testing.T) {
	for _, minutes := range []int{3, 10, 11} {
		t.Run(fmt.Sprintf("%dmin", minutes), func(t *testing.T) {
			mono := fakeMono(t)
			b := newBillingTest(t, "off", "11", map[string]string{"plan_sim1_gb": "0.5"})
			start := calCycle.Add(time.Duration(1-minutes) * time.Minute)
			b.fake.ctr["rmnet_data1"] = [2]uint64{}
			b.sample(t, start)
			delete(b.fake.ctr, "rmnet_data1")
			for i := 1; i < minutes; i++ {
				*mono += time.Minute
				b.sample(t, start.Add(time.Duration(i)*time.Minute))
			}
			at := calCycle.Add(time.Minute)
			*mono += time.Minute
			b.fake.ctr["rmnet_data1"] = [2]uint64{puGiB, 0}
			b.sample(t, at)
			if r := b.report("cycle", at); r["sources"].(map[string]any)["date_uncertain"] != true {
				t.Error("缺少跨期缺口提示")
			}
			if p := b.panel(t, at); p.raw != puGiB || p.one != puGiB || b.checkAlerts(at) != 0 {
				t.Fatalf("跨期未确认量只计入原始账单，实际 %+v，提醒 %+v", p, b.fake.alrts)
			}
			at = at.Add(time.Minute)
			*mono += time.Minute
			b.fake.ctr["rmnet_data0"] = [2]uint64{1, puGiB + 1}
			b.sample(t, at)
			b.puEngine = newPuEngine(b.hncDir, b.env)
			p := b.panel(t, at)
			if n := b.checkAlerts(at); p.raw != 2*puGiB || p.one != p.raw || n != 1 || b.fake.alrts[0].Extra["used_bytes"] != uint64(puGiB) || b.checkAlerts(at) != 0 {
				t.Fatalf("重载后仅已确认的 1 GiB 应提醒一次，实际 %+v，提醒 %+v", p, b.fake.alrts)
			}
		})
	}
}

func TestPhoneBillingManualSIMCheck(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		change, manual, restart bool
	}{
		{"同卡", false, true, false},
		{"切卡后台先采", true, false, false},
		{"切卡手动先采", true, true, false},
		{"切卡补采后重启", true, true, true},
		{"同卡补采后重启", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "off", "11", map[string]string{"plan_sim1_gb": "0.5", "plan_sim2_gb": "10"})
			defer puEng.Store(puEng.Swap(b.puEngine))
			b.sample(t, calNow.Add(-2*time.Minute))
			if tc.change {
				b.active = "33"
			}
			b.fake.ctr["rmnet_data0"] = [2]uint64{1 + puGiB, 1}
			at := calNow.Add(-time.Minute)
			if !tc.manual {
				b.sample(t, at)
			}
			probes := b.probes
			if r := actionPhoneUsageSetAt(b.hncDir, map[string]string{"anchor_sim2_gb": "2"}, at); !r.OK || probes != b.probes {
				t.Fatalf("补采不应调用外部探测 %+v，探测次数 %d/%d", r, probes, b.probes)
			}
			if tc.restart {
				b.puEngine = newPuEngine(b.hncDir, b.env)
				puEng.Store(b.puEngine)
			}
			before := b.checkAlerts(at)
			if p := b.panel(t, at); p.raw != puGiB || p.unknown != puGiB || p.one != 0 || p.two != 2*puGiB || before != 0 {
				t.Errorf("复核前过渡量待确认，实际 %+v，提醒 %+v", p, b.fake.alrts)
			}
			b.sample(t, calNow)
			b.puEngine = newPuEngine(b.hncDir, b.env)
			p := b.panel(t, calNow)
			one, unknown, alerts := uint64(puGiB), uint64(0), 1
			if tc.change {
				one, unknown, alerts = 0, puGiB, 0
			}
			if n := b.checkAlerts(calNow); p.one != one || p.unknown != unknown || p.two != 2*puGiB || p.raw != puGiB || n != alerts {
				t.Fatalf("核验后 %+v，提醒 %+v", p, b.fake.alrts)
			}
		})
	}
}

func TestPhoneBillingMixedInterfaces(t *testing.T) {
	for _, late := range []uint64{0, 1024} {
		t.Run(fmt.Sprintf("late_%d", late), func(t *testing.T) {
			b := newBillingTest(t, "off", "11", map[string]string{"plan_sim2_gb": "0.5"})
			b.fake.route = "rmnet_data0"
			b.sample(t, calNow.Add(-3*time.Minute))
			delete(b.fake.ctr, "rmnet_data0")
			b.active, b.fake.route = "33", "rmnet_data1"
			b.fake.ctr[b.fake.route] = [2]uint64{}
			b.sample(t, calNow.Add(-2*time.Minute))
			b.sample(t, calNow.Add(-time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{1 + late, 1}
			b.fake.ctr["rmnet_data1"] = [2]uint64{768 * mib, 256 * mib}
			b.fake.ctr["wlan2"] = [2]uint64{128 * mib, 256 * mib}
			b.sample(t, calNow)
			b.puEngine = newPuEngine(b.hncDir, b.env)
			p := b.panel(t, calNow)
			if n := b.checkAlerts(calNow); p.one != 0 || p.two != puGiB || p.unknown != late || p.raw != puGiB+late || n != 1 || b.fake.alrts[0].Extra["slot"] != 2 {
				t.Fatalf("迟到量不应改变稳定接口归属 %+v，提醒 %+v", p, b.fake.alrts)
			}
			row := b.report("cycle", calNow)["by_sim"].([]map[string]any)[0]
			if row["slot"] != 2 || row["local_rx"] != uint64(512*mib) || row["local_tx"] != uint64(128*mib) || row["hotspot_total"] != uint64(384*mib) {
				t.Fatalf("卡 2 本机与热点方向拆分错误 %+v", row)
			}
		})
	}
}

func TestPhoneBillingRestoredSlotLimit(t *testing.T) {
	source := newBillingTest(t, "off", "33", map[string]string{"plan_sim2_gb": "1", "anchor_sim2_gb": "2"})
	bundle, err := ExportBackupBundle(source.hncDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		slots   int
		readErr bool
	}{
		{1, false}, {2, false}, {1, true}, {2, true},
	} {
		slots := tc.slots
		t.Run(fmt.Sprintf("%d/error=%t", slots, tc.readErr), func(t *testing.T) {
			b := newBillingTest(t, "off", "11", map[string]string{})
			if _, err := RestoreBackupBundle(b.hncDir, bundle); err != nil {
				t.Fatal(err)
			}
			b.env.simProbe = func() puSIMProbe {
				return puSIMProbe{Active: puSIM{Slot: 1, SubID: 11}, SlotsKnown: true, MaxSlots: slots, Slots: map[int]puSIM{1: {Slot: 1, SubID: 11}, 2: {Slot: 2, SubID: 33}}}
			}
			if tc.readErr {
				b.env.readNetDev = func() ([]byte, error) { return nil, io.ErrUnexpectedEOF }
				if b.tick(calNow) != nil {
					t.Fatal("读取失败时不能更新计数")
				}
			} else {
				b.sample(t, calNow)
			}
			r := b.report("cycle", calNow)
			n := b.checkAlerts(calNow)
			if r["max_slots"] != slots || len(r["by_sim"].([]map[string]any)) != slots || puLoadConfig(b.hncDir).AnchorGB["2"] != 2 || n != slots-1 || n == 1 && b.fake.alrts[0].Extra["slot"] != 2 {
				t.Fatalf("恢复配置后应按物理槽数提醒，面板 %+v，提醒 %+v", r, b.fake.alrts)
			}
		})
	}
}

func TestPhoneBillingRestoredAnchorLedger(t *testing.T) {
	for _, tc := range []struct {
		name           string
		fresh, nextDay bool
	}{
		{"原账", false, false},
		{"同日重装", true, false},
		{"次日重装", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mono := fakeMono(t)
			at := calNow.AddDate(0, 0, -5)
			b := newBillingTest(t, "off", "11", map[string]string{"plan_sim1_gb": "4", "warn_percent": "100"})
			defer puEng.Store(puEng.Swap(b.puEngine))
			b.sample(t, at.Add(-time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{1 + 2*puGiB, 1}
			*mono += time.Minute
			b.sample(t, at)
			if r := actionPhoneUsageSetAt(b.hncDir, map[string]string{"anchor_sim1_gb": "3.5"}, at); !r.OK {
				t.Fatal(r)
			}
			bundle, err := ExportBackupBundle(b.hncDir)
			if err != nil {
				t.Fatal(err)
			}
			dir := b.hncDir
			if tc.fresh {
				dir = clockTestDir(t)
				b.fake.ctr["rmnet_data0"] = [2]uint64{1, 1}
			}
			if tc.nextDay {
				at = at.Add(24 * time.Hour)
				*mono += 24 * time.Hour
			}
			b.puEngine = newPuEngine(dir, b.env)
			puEng.Store(b.puEngine)
			at = at.Add(time.Minute)
			*mono += time.Minute
			b.sample(t, at)
			if _, err := RestoreBackupBundle(dir, bundle); err != nil {
				t.Fatal(err)
			}
			before := b.panel(t, at)
			if before.one != 3.5*puGiB || b.checkAlerts(at) != 0 {
				t.Fatalf("恢复起点错误 %+v", before)
			}
			v := b.fake.ctr["rmnet_data0"]
			v[0] += puGiB
			b.fake.ctr["rmnet_data0"] = v
			at = at.Add(time.Minute)
			*mono += time.Minute
			b.sample(t, at)
			b.puEngine = newPuEngine(dir, b.env)
			p := b.panel(t, at)
			if n := b.checkAlerts(at); p.raw != before.raw+puGiB || p.one != 4.5*puGiB || n != 1 || b.fake.alrts[0].Extra["used_bytes"] != uint64(4.5*puGiB) {
				t.Fatalf("恢复后新增 1 GiB 应提醒，实际 %+v，提醒 %+v", p, b.fake.alrts)
			}
		})
	}
}

func TestPhoneBillingAmbiguousSubscriber(t *testing.T) {
	for _, tc := range []struct {
		name, mode, other, subID string
		slot                     int
	}{
		{"同网自动", "auto", "mcc_string=460, mnc_string=00, imsi=NULL", "", 0},
		{"同网优先", "prefer", "mcc_string=460, mnc_string=00, imsi=NULL", "", 0},
		{"同名无网络码", "auto", "imsi=NULL", "", 0},
		{"通用卡名", "prefer", "carrier_name=SIM 2", "", 0},
		{"未知卡名", "auto", "carrier_name=旅行副卡", "", 0},
		{"显示名来源未知", "prefer", "carrier_name=NULL, display_name=电信, name_source=0", "", 0},
		{"卡内运营商名", "prefer", "carrier_name=NULL, display_name=电信, name_source=1", "", 1},
		{"自定义异网名", "prefer", "carrier_name=NULL, display_name=电信, name_source=2", "", 0},
		{"明确异网", "prefer", "carrier_name=China Telecom, display_name=移动, name_source=2", "", 1},
		{"部分前缀", "prefer", "imsi=46000...", "", 0},
		{"明确订阅", "prefer", "mcc_string=460, mnc_string=00, imsi=NULL", ", subId=33", 2},
		{"前缀不同", "prefer", "imsi=460009999999", "", 1},
		{"网络码不同", "auto", "mcc_string=460, mnc_string=11, imsi=NULL", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, tc.mode, "33", map[string]string{"plan_sim1_gb": "0.5", "plan_sim2_gb": "10"})
			other := tc.other
			if !strings.Contains(other, "carrier_name=") {
				other = "carrier_name=CMCC, " + other
			}
			b.rows = "Row: 0 _id=11, sim_id=0, carrier_name=CMCC, mcc_string=460, mnc_string=00, imsi=460001111111\nRow: 1 _id=33, sim_id=1, " + other
			b.sample(t, calNow.Add(-time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{1 + puGiB, 1}
			b.sample(t, calNow)
			xt := strings.Replace(billingBucket(calNow.Add(-time.Hour), 11, "rb=1073741824 tb=0"), "subId=11", "subscriberId=460001..."+tc.subID, 1)
			r := b.reconcile(t, calNow, xt)
			p := b.panel(t, calNow)
			one, alerts := uint64(0), 0
			if tc.slot == 1 {
				one, alerts = puGiB, 1
			}
			if n := b.checkAlerts(calNow); r.NetstatsCellTotal != puGiB || len(r.NetstatsCellBySim) != 1 || r.NetstatsCellBySim[0].Slot != tc.slot || p.raw != puGiB || p.one != one || p.two != puGiB || n != alerts {
				t.Fatalf("系统账 %+v，面板 %+v，提醒 %+v", r.NetstatsCellBySim, p, b.fake.alrts)
			}
		})
	}
}

func TestPhoneBillingManualBatches(t *testing.T) {
	for _, interrupted := range []bool{false, true} {
		t.Run(fmt.Sprint("switch_on_partial=", interrupted), func(t *testing.T) {
			b := newBillingTest(t, "off", "11", map[string]string{"plan_sim1_gb": "0.5", "plan_sim2_gb": "10"})
			defer puEng.Store(puEng.Swap(b.puEngine))
			b.sample(t, calNow.Add(-5*time.Minute))
			save := func(minutes int, rx uint64, field, value string) {
				t.Helper()
				b.fake.ctr["rmnet_data0"] = [2]uint64{1 + rx, 1}
				at := calNow.Add(-time.Duration(minutes) * time.Minute)
				if r := actionPhoneUsageSetAt(b.hncDir, map[string]string{field: value}, at); !r.OK {
					t.Fatal(r)
				}
			}
			save(4, puGiB, "anchor_sim1_gb", "0.25")
			if interrupted {
				b.active = "33"
				read := b.env.readNetDev
				b.env.readNetDev = func() ([]byte, error) { return []byte("truncated"), nil }
				if b.tick(calNow.Add(-3*time.Minute)) != nil {
					t.Fatal("残帧不应消耗计数器")
				}
				b.env.readNetDev = read
			}
			const raw = puGiB + 1024 + 32*mib
			save(2, puGiB+1024, "anchor_sim2_gb", "2")
			save(1, raw, "anchor_sim2_gb", "2")
			b.sample(t, calNow)
			b.puEngine = newPuEngine(b.hncDir, b.env)
			one, unknown := uint64(256*mib+1024+32*mib), uint64(0)
			if interrupted {
				one, unknown = 256*mib, puGiB+1024
			}
			if p := b.panel(t, calNow); p.one != one || p.two != 2*puGiB || p.unknown != unknown || p.raw != raw || b.checkAlerts(calNow) != 0 {
				t.Fatalf("连续补采必须各自保留校准分界，切卡后不可借用后一批归属 %+v", p)
			}
		})
	}
}

func TestPhoneBillingManualProbeHistory(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		restart, midnight, switched bool
	}{
		{"同卡重载", true, false, false},
		{"同卡跨日", false, true, false},
		{"同卡重载跨日", true, true, false},
		{"切卡重载跨日", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mono := fakeMono(t)
			b := newBillingTest(t, "off", "11", map[string]string{"plan_sim1_gb": "0.5", "plan_sim2_gb": "10"})
			defer puEng.Store(puEng.Swap(b.puEngine))
			at := calNow.Add(-time.Minute)
			if tc.midnight {
				at = puMidnight(calNow).Add(-time.Minute)
			}
			b.sample(t, at.Add(-time.Minute))
			const raw = puGiB + 32*mib
			for i, rx := range []uint64{puGiB, raw} {
				*mono += time.Minute
				b.fake.ctr["rmnet_data0"] = [2]uint64{1 + rx, 1}
				if r := actionPhoneUsageSetAt(b.hncDir, map[string]string{"anchor_sim2_gb": "2"}, at); !r.OK {
					t.Fatal(r)
				}
				if p := b.panel(t, at); p.raw != rx || p.unknown != rx || p.one != 0 || p.two != 2*puGiB {
					t.Fatalf("核验前账目不一致 %+v", p)
				}
				if i == 0 && tc.restart {
					b.puEngine = newPuEngine(b.hncDir, b.env)
					puEng.Store(b.puEngine)
				}
				at = at.Add(time.Minute)
			}
			if tc.switched {
				b.active = "33"
			}
			*mono += time.Minute
			b.sample(t, at)
			b.puEngine = newPuEngine(b.hncDir, b.env)
			one, unknown, n := uint64(raw), uint64(0), 1
			if tc.switched {
				one, unknown, n = 0, raw, 0
			}
			p := b.panel(t, at)
			if got := b.checkAlerts(at); p.raw != raw || p.unknown != unknown || p.one != one || p.two != 2*puGiB || got != n {
				t.Fatalf("补采跨日或重载后账目不一致 %+v，提醒 %d", p, got)
			}
		})
	}
}

func TestPhoneBillingManualProbeDuringPartialRead(t *testing.T) {
	for _, tc := range []struct {
		active  string
		readErr bool
	}{
		{"11", false}, {"33", false}, {"11", true}, {"33", true},
	} {
		t.Run(fmt.Sprintf("%s/error=%t", tc.active, tc.readErr), func(t *testing.T) {
			b := newBillingTest(t, "off", "11", map[string]string{"plan_sim1_gb": "0.5", "plan_sim2_gb": "10"})
			defer puEng.Store(puEng.Swap(b.puEngine))
			b.sample(t, calNow.Add(-3*time.Minute))
			b.fake.ctr["rmnet_data0"] = [2]uint64{1 + puGiB, 1}
			if r := actionPhoneUsageSetAt(b.hncDir, map[string]string{"anchor_sim2_gb": "2"}, calNow.Add(-2*time.Minute)); !r.OK {
				t.Fatal(r)
			}
			b.active = tc.active
			read := b.env.readNetDev
			b.env.readNetDev = func() ([]byte, error) {
				if tc.readErr {
					return fakeNetDev(b.fake.ctr), io.ErrUnexpectedEOF
				}
				return []byte("truncated"), nil
			}
			at := calNow.Add(-time.Minute)
			if b.tick(at) != nil {
				t.Fatal("残帧不应消费接口计数")
			}
			if err := b.persist(at); err != nil {
				t.Fatal(err)
			}
			b.env.readNetDev = read
			b.puEngine = newPuEngine(b.hncDir, b.env)
			b.active = "11"
			const raw = puGiB + 32*mib
			b.fake.ctr["rmnet_data0"] = [2]uint64{1 + raw, 1}
			b.sample(t, calNow)
			one, unknown, n := uint64(raw), uint64(0), 1
			if tc.active == "33" {
				one, unknown, n = 0, raw, 0
			}
			p := b.panel(t, calNow)
			if got := b.checkAlerts(calNow); p.raw != raw || p.one != one || p.two != 2*puGiB || p.unknown != unknown || got != n {
				t.Fatalf("忽略了残帧期间的订阅变化 %+v，提醒 %d", p, got)
			}
			at = calNow.Add(time.Minute)
			b.fake.ctr["rmnet_data0"] = [2]uint64{1 + raw + 8*mib, 1}
			b.sample(t, at)
			if p := b.panel(t, at); p.raw != raw+8*mib || p.one != one+8*mib || p.unknown != unknown {
				t.Fatalf("恢复稳定后的新增量应归卡 1，实际 %+v", p)
			}
		})
	}
}

func TestPhoneBillingUnreadablePastManualDay(t *testing.T) {
	mono := fakeMono(t)
	b := newBillingTest(t, "off", "11", map[string]string{"billing_day": "1", "plan_sim1_gb": "0.5"})
	defer puEng.Store(puEng.Swap(b.puEngine))
	b.sample(t, calCycle.Add(-2*time.Minute))
	*mono += time.Minute
	b.fake.ctr["rmnet_data0"] = [2]uint64{1 + mib, 1}
	at := calCycle.Add(-time.Minute)
	if r := actionPhoneUsageSetAt(b.hncDir, map[string]string{"anchor_sim1_gb": "0.125"}, at); !r.OK {
		t.Fatal(r)
	}
	path := puDayPath(b.hncDir, at.Format("20060102"))
	writeFileT(t, path, "{")
	b.puEngine = newPuEngine(b.hncDir, b.env)
	*mono += time.Minute
	b.sample(t, calCycle)
	*mono += time.Minute
	at = calCycle.Add(time.Minute)
	b.fake.ctr["rmnet_data0"] = [2]uint64{1 + mib + puGiB, 1}
	b.sample(t, at)
	b.puEngine = newPuEngine(b.hncDir, b.env)
	p := b.panel(t, at)
	if n := b.checkAlerts(at); p.raw != puGiB || p.one != puGiB || p.unknown != 0 || n != 1 || readFileStr(path) != "{" {
		t.Fatalf("旧日账损坏不能阻断新账期或覆盖旧账，实际 %+v，提醒 %d", p, n)
	}
}
