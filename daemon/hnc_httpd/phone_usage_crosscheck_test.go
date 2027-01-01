package main

import (
	"strings"
	"testing"
	"time"
)

func TestPhoneBillingMultiDayGap(t *testing.T) {
	for _, tc := range []struct {
		name       string
		from       time.Time
		wantAlerts int
	}{
		{"跨过账期首日", calCycle.Add(-time.Minute), 0},
		{"跨日仍在同一账期", calCycle.Add(time.Minute), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, f := clockTestDir(t), ledgerPhone()
			mono, boot, _ := ledgerClocks(t)
			if r := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim1_gb": "0.5", "use_netstats": "off"}, tc.from); !r.OK {
				t.Fatal(r)
			}
			p := newPuEngine(dir, f.env())
			if p.tick(tc.from) == nil {
				t.Fatal(p.lastErr)
			}
			p.flush(tc.from)
			at := calCycle.Add(25 * time.Hour)
			*mono += time.Minute
			*boot += at.Sub(tc.from)
			f.ctr[f.route] = [2]uint64{10 + puGiB, 7}
			if p.tick(at) == nil {
				t.Fatal(p.lastErr)
			}
			p.flush(at)
			p = newPuEngine(dir, p.env)
			r := p.report("cycle", at)
			got := r["totals"].(map[string]puRxTx)["cellular"].Total
			n := p.checkAlerts(at)
			sources := r["sources"].(map[string]any)
			if got != puGiB || sources["date_uncertain"] != true || (tc.wantAlerts == 0 && sources["history_incomplete"] != true) || n != tc.wantAlerts {
				t.Fatalf("恢复后实测 %d，提醒 %d 次，应提醒 %d 次，状态 %+v", got, n, tc.wantAlerts, r["sources"])
			}
			*mono += time.Minute
			*boot += time.Minute
			at = at.Add(time.Minute)
			f.ctr[f.route] = [2]uint64{10 + puGiB, 7 + puGiB}
			if p.tick(at) == nil {
				t.Fatal(p.lastErr)
			}
			p.flush(at)
			p = newPuEngine(dir, p.env)
			if n := p.checkAlerts(at); n != 1-tc.wantAlerts || len(f.alrts) != 1 || f.alrts[0].Extra["used_bytes"] != uint64(puGiB) || p.checkAlerts(at) != 0 {
				t.Fatalf("确认后的 1 GiB 应触发一次提醒，实际 %+v", f.alrts)
			}
		})
	}
}

func TestPhoneBillingStaggeredRecovery(t *testing.T) {
	for _, mode := range []string{"before", "same", "anchor"} {
		t.Run(mode, func(t *testing.T) {
			dir, f := clockTestDir(t), ledgerPhone()
			mono := fakeMono(t)
			start := calCycle.Add(-20 * time.Minute)
			if r := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim1_gb": "0.5", "use_netstats": "off"}, start); !r.OK {
				t.Fatal(r)
			}
			p := newPuEngine(dir, f.env())
			f.ctr["rmnet_data1"] = [2]uint64{1, 1}
			for i := 0; i <= 23; i++ {
				at := start.Add(time.Duration(i) * time.Minute)
				*mono += time.Minute
				switch i {
				case 1:
					delete(f.ctr, "rmnet_data1")
				case 21:
					if mode == "before" {
						f.ctr[f.route] = [2]uint64{10 + puGiB, 7}
					}
				case 22:
					if mode == "same" {
						f.ctr[f.route] = [2]uint64{10 + puGiB, 7}
					}
					f.ctr["rmnet_data1"] = [2]uint64{1 + puGiB, 1}
				}
				if p.tick(at) == nil {
					t.Fatal(p.lastErr)
				}
				p.flush(at)
				if i == 21 && mode == "anchor" {
					if r := actionPhoneUsageSetAt(dir, map[string]string{"anchor_sim1_gb": "0.125"}, at); !r.OK {
						t.Fatal(r)
					}
				}
			}
			at := start.Add(23 * time.Minute)
			p = newPuEngine(dir, p.env)
			r := p.report("cycle", at)
			raw := r["totals"].(map[string]puRxTx)["cellular"].Total
			if mode == "anchor" {
				if n := p.checkAlerts(at); raw != puGiB || n != 0 || r["by_sim"].([]map[string]any)[0]["cycle_used"] != uint64(128*mib) {
					t.Fatalf("晚到的跨期量不得计入校准后提醒，实际总量 %d，提醒 %+v", raw, f.alrts)
				}
				return
			}
			if n := p.checkAlerts(at); raw != 2*puGiB || n != 1 || f.alrts[0].Extra["used_bytes"] != uint64(puGiB) {
				t.Fatalf("恢复前的本期实测 1 GiB 已足额，跨期 1 GiB 不参与提醒，实际总量 %d，提醒 %+v", raw, f.alrts)
			}
		})
	}
}

func TestPhoneBillingSharedPrefix(t *testing.T) {
	const active = "[SubscriptionInfo: id=11 simSlotIndex=0 carrierName=CMCC imsi=460001111111]\n"
	const old = "[SubscriptionInfo: id=44 simSlotIndex=-1 carrierName=CMCC imsi=460001222222]\n"
	const other = "[SubscriptionInfo: id=33 simSlotIndex=1 carrierName=Beta imsi=460001222222]\n"
	const rows = "Row: 0 _id=11, sim_id=0, carrier_name=CMCC, imsi=460001111111\nRow: 1 _id=33, sim_id=1, carrier_name=Beta, imsi=460001222222"
	for _, tc := range []struct {
		name, isub, ident string
		want              uint64
	}{
		{"回退同前缀", "", "subscriberId=460001...", 0},
		{"原生同前缀", active + other, "subscriberId=460001...", 0},
		{"原生已拔出同前缀", active + old, "subscriberId=460001...", 0},
		{"原生明确订阅号", active + old, "subscriberId=460001..., subId=11", puGiB},
		{"原生前缀足够长", active + old, "subscriberId=46000111...", puGiB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingTest(t, "prefer", "11", map[string]string{"plan_sim1_gb": "0.5", "plan_sim2_gb": "0.5"})
			b.rows = rows
			b.sample(t, calNow)
			xt := strings.Replace(billingBucket(calNow.Add(-time.Hour), 11, "rb=1073741824"), "subId=11", tc.ident, 1)
			c := calInstall(b.hncDir, calEnv{run: func(_ time.Duration, cmd string, args ...string) (string, error) {
				switch cmd + " " + strings.Join(args, " ") {
				case "dumpsys netstats --full":
					return "Xt stats:\n  Complete history:\n" + xt, nil
				case "dumpsys isub":
					return tc.isub, nil
				case "content query --uri content://telephony/siminfo":
					return rows, nil
				}
				return "", nil
			}})
			c.check(calNow, b.puEngine)
			p := b.panel(t, calNow)
			if n := b.checkAlerts(calNow); p.one != tc.want || p.two != 0 || c.result().NetstatsCellTotal != puGiB || (n == 1) != (tc.want > 0) {
				t.Fatalf("系统总量 1 GiB，期望卡1用量 %d，实际 %+v，提醒 %d", tc.want, p, n)
			}
		})
	}
}

func TestPhoneBillingMissingAtAnchor(t *testing.T) {
	dir, f := clockTestDir(t), ledgerPhone()
	mono := fakeMono(t)
	p := newPuEngine(dir, f.env())
	prev := puEng.Swap(p)
	defer puEng.Store(prev)
	at := calNow.Add(-time.Minute)
	if p.tick(at) == nil {
		t.Fatal(p.lastErr)
	}
	p.flush(at)
	delete(f.ctr, f.route)
	*mono += time.Minute
	if r := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim1_gb": "2", "anchor_sim1_gb": "1.125", "use_netstats": "off"}, calNow); !r.OK {
		t.Fatal(r)
	}
	p = newPuEngine(dir, p.env)
	at = calNow.Add(time.Minute)
	*mono += time.Minute
	f.ctr[f.route] = [2]uint64{10 + puGiB, 7}
	if p.tick(at) == nil {
		t.Fatal(p.lastErr)
	}
	p.flush(at)
	p = newPuEngine(dir, p.env)
	r := p.report("cycle", at)
	row := r["by_sim"].([]map[string]any)[0]
	if n := p.checkAlerts(at); row["total"] != uint64(puGiB) || row["cycle_used"] != uint64(1152*mib) || n != 0 {
		t.Fatalf("补记应保留在原始用量，掌厅 1152 MiB 不能再累加校准前流量，实际 %+v，提醒 %d", row, n)
	}
	*mono += time.Minute
	at = at.Add(time.Minute)
	f.ctr[f.route] = [2]uint64{10 + 2*puGiB, 7}
	if p.tick(at) == nil {
		t.Fatal(p.lastErr)
	}
	p.flush(at)
	if n := p.checkAlerts(at); n != 1 || f.alrts[0].Extra["used_bytes"] != uint64(2176*mib) {
		t.Fatalf("恢复后的新增 1 GiB 应提醒，实际 %+v", f.alrts)
	}
}
