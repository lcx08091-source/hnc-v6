package main

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func ledgerCal(t *testing.T, dir string) *calibrator {
	t.Helper()
	env := fakeCalEnv(t, "android14_full.txt")
	run := env.run
	env.run = func(timeout time.Duration, name string, args ...string) (string, error) {
		if name == "dumpsys" && len(args) == 2 && args[1] == "--full" {
			return fmt.Sprintf("Xt stats:\n  Complete history:\n  ident=[{type=MOBILE, metered=true, subId=1}] uid=-1 set=ALL tag=0x0\n    NetworkStatsHistory: bucketDuration=60\n      st=%d rb=%d rp=1 tb=0 tp=0 op=0\n", calCycle.Unix(), 1040*mib), nil
		}
		return run(timeout, name, args...)
	}
	c := calInstall(dir, env)
	t.Cleanup(func() { calReg.mu.Lock(); delete(calReg.m, dir); calReg.mu.Unlock() })
	return c
}

func TestPuCoverageStart(t *testing.T) {
	for _, minute := range []int{0, 1, 58, 59, 60, 61} {
		for _, old := range []bool{true, false} {
			t.Run(fmt.Sprintf("minute=%d/old=%v", minute, old), func(t *testing.T) {
				dir, f := clockTestDir(t), ledgerPhone()
				mono := fakeMono(t)
				start := calCycle.Add(time.Duration(minute) * time.Minute)
				if old {
					if err := puSaveDay(dir, newPuDay("20260828")); err != nil {
						t.Fatal(err)
					}
				}
				if r := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim1_gb": "1", "use_netstats": "auto"}, start); !r.OK {
					t.Fatal(r)
				}
				p := newPuEngine(dir, f.env())
				for _, age := range []time.Duration{0, time.Minute, 4 * time.Hour} {
					now := start.Add(age)
					*mono = time.Hour + age
					if age > 0 {
						f.ctr[f.route] = [2]uint64{10 + 16*mib, 7}
					}
					if p.tick(now) == nil {
						t.Fatal(p.lastErr)
					}
					p.flush(now)
				}
				p = newPuEngine(dir, f.env())
				now := start.Add(4 * time.Hour)
				if p.tick(now) == nil {
					t.Fatal("重启")
				}
				c := ledgerCal(t, dir)
				c.check(now, p)
				res := c.result()
				if res == nil || !res.NetstatsOK || res.NetstatsCellTotal != 1040*mib {
					t.Fatalf("统计夹具无效 %+v", res)
				}
				r := p.report("cycle", now)
				got := r["by_sim"].([]map[string]any)[0]["cycle_used"]
				source, n := r["primary_source"], p.checkAlerts(now)
				t.Logf("首拍 %s，全量 %v，来源 %v，用量 %v，提醒 %d", start.Format("15:04"), res.WindowFull, source, got, n)
				if minute == 0 {
					if !res.WindowFull || source != "hnc" || got != uint64(16*mib) || n != 0 {
						t.Error("连续覆盖误判")
					}
				} else if res.WindowFull || source != "netstats" || got != uint64(1040*mib) || n != 1 || p.checkAlerts(now) != 0 {
					t.Error("部分覆盖导致选源或提醒错误")
				}
			})
		}
	}
}

func TestPuCoverageZeroAndReboot(t *testing.T) {
	dir, f := clockTestDir(t), ledgerPhone()
	mono := fakeMono(t)
	c := ledgerCal(t, dir)
	p := newPuEngine(dir, f.env())
	if p.tick(calCycle) == nil {
		t.Fatal("首拍")
	}
	p.flush(calCycle)
	for _, day := range []int{1, 2, 3} {
		now := calCycle.AddDate(0, 0, day)
		*mono = time.Hour + now.Sub(calCycle)
		if day == 2 {
			p = newPuEngine(dir, f.env())
		}
		if day == 3 {
			f.boot = "B"
			p = newPuEngine(dir, f.env())
		}
		if p.tick(now) == nil {
			t.Fatal("采样失败")
		}
		p.flush(now)
		c.check(now, p)
		if r := c.result(); r == nil || r.WindowFull != (day != 3) {
			t.Errorf("第 %d 天覆盖不符 %+v", day, r)
		}
	}
}

func TestPuBillingTimezone(t *testing.T) {
	for _, tc := range []struct{ start, offset int }{{10, 8}, {10, 7}, {70, 7}, {-10, 9}, {10, -8}, {-10, 14}} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			dir, f := clockTestDir(t), ledgerPhone()
			_, boot, _ := ledgerClocks(t)
			observed := calCycle.Add(time.Duration(tc.start) * time.Minute)
			start := observed.Add(-time.Minute)
			if r := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim1_gb": "0.5", "use_netstats": "off"}, start); !r.OK {
				t.Fatal(r)
			}
			p := newPuEngine(dir, f.env())
			if p.tick(start) == nil {
				t.Fatal("首拍")
			}
			p.flush(start)
			*boot += time.Minute
			f.ctr[f.route] = [2]uint64{10 + puGiB, 7}
			if p.tick(observed) == nil {
				t.Fatal("增量")
			}
			p.flush(observed)
			clockForget(dir)
			p = newPuEngine(dir, f.env())
			now := observed.Add(3 * time.Hour).In(time.FixedZone("travel", tc.offset*3600))
			*boot += 3 * time.Hour
			if p.tick(now) == nil {
				t.Fatal("异地重启")
			}
			p.flush(now)
			r := p.report("cycle", now)
			got := r["by_sim"].([]map[string]any)[0]["cycle_used"]
			n := p.checkAlerts(now)
			t.Logf("事件 %d，账期 %v，用量 %v，提醒 %d", observed.Unix(), r["since"], got, n)
			if r["since"] != calCycle.Unix() || r["cycle_start"] != r["since"] || r["cycle_end"] != puCycleEnd(calCycle).Unix() ||
				tc.start >= 0 && (got != uint64(puGiB) || n != 1) || tc.start < 0 && (got != uint64(0) || n != 0) {
				t.Fatal("公布窗口、账单和提醒不一致")
			}
			c := ledgerCal(t, dir)
			if ar := actionPhoneUsageSetAt(dir, map[string]string{"use_netstats": "auto"}, now); !ar.OK {
				t.Fatal(ar)
			}
			c.check(now, p)
			if res := c.result(); res == nil || res.CycleStart != calCycle.Unix() {
				t.Fatalf("对账起点不一致 %+v", res)
			}
		})
	}
}

func TestPuUncertainBoundary(t *testing.T) {
	for _, mode := range []string{"legacy", "suspend"} {
		t.Run(mode, func(t *testing.T) {
			dir, f := clockTestDir(t), ledgerPhone()
			mono, boot, _ := ledgerClocks(t)
			origin := calCycle.Add(-5 * time.Minute)
			if r := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim1_gb": "0.5", "use_netstats": "off"}, origin); !r.OK {
				t.Fatal(r)
			}
			p := newPuEngine(dir, f.env())
			if p.tick(origin) == nil {
				t.Fatal("首拍失败")
			}
			p.flush(origin)
			if mode == "legacy" {
				writeFileT(t, puDayPath(dir, calCycle.Format("20060102")), `{"date":"20260901","cell":{"1|A":[1073741824,0]}}`)
			} else {
				f.ctr[f.route] = [2]uint64{10 + puGiB, 7}
			}
			now := origin.Add(20 * time.Minute)
			*mono += time.Minute
			*boot += 20 * time.Minute
			if p.tick(now) == nil {
				t.Fatal("跨期采样失败")
			}
			p.flush(now)
			r := p.report("cycle", now)
			if r["totals"].(map[string]puRxTx)["cellular"].Total != puGiB || r["sources"].(map[string]any)["date_uncertain"] != true || p.checkAlerts(now) != 0 {
				t.Fatalf("跨期来源未明却未向使用者提示 %v", r["sources"])
			}
			// 不确定的是跨界增量，不能因此漏掉整天后续的有效提醒。
			*mono += time.Minute
			*boot += time.Minute
			now = now.Add(time.Minute)
			v := f.ctr[f.route]
			v[1] += puGiB
			f.ctr[f.route] = v
			if p.tick(now) == nil {
				t.Fatal("确认后的增量丢失")
			}
			p.flush(now)
			p = newPuEngine(dir, f.env())
			if p.checkAlerts(now) != 1 || p.checkAlerts(now) != 0 {
				t.Fatal("同日新增的确定流量应触发一次提醒")
			}
		})
	}
}

func TestPuCoverageInterrupted(t *testing.T) {
	for _, kind := range []string{"missing", "incomplete", "reset", "stale", "idle"} {
		t.Run(kind, func(t *testing.T) {
			dir, f := clockTestDir(t), ledgerPhone()
			mono := fakeMono(t)
			c := ledgerCal(t, dir)
			p := newPuEngine(dir, f.env())
			if p.tick(calCycle) == nil {
				t.Fatal("首拍")
			}
			for i := 1; i <= 2; i++ {
				*mono += time.Minute
				at := calCycle.Add(time.Duration(i) * time.Minute)
				f.ctr[f.route] = [2]uint64{10 + uint64(i)*mib, 7}
				if p.tick(at) == nil {
					t.Fatal("有效采样")
				}
				p.flush(at)
			}
			now := calCycle.Add(3 * time.Minute)
			*mono += time.Minute
			switch kind {
			case "missing":
				if err := os.Remove(puDayPath(dir, "20260901")); err != nil {
					t.Fatal(err)
				}
				p = newPuEngine(dir, f.env())
			case "incomplete":
				read := p.env.readNetDev
				p.env.readNetDev = func() ([]byte, error) { return []byte("rmnet_data0: 11\n"), nil }
				if p.tick(now) != nil {
					t.Fatal("残行被接受")
				}
				p.env.readNetDev = read
				*mono += time.Minute
				now = now.Add(time.Minute)
			case "reset":
				f.ctr[f.route] = [2]uint64{1, 2}
			}
			if p.tick(now) == nil {
				t.Fatal("重新采样")
			}
			if kind == "stale" {
				now = now.Add(time.Hour)
				*mono += time.Hour
			} else if kind == "idle" {
				now = now.Add(4 * time.Minute)
				*mono += 4 * time.Minute
			}
			c.check(now, p)
			if r := c.result(); r == nil || r.WindowFull != (kind == "idle") {
				t.Fatalf("缺口或节能采样误判 %+v", r)
			}
		})
	}
}

func TestPuBillingDaylightSaving(t *testing.T) {
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip("当前环境无夏令时数据")
	}
	for _, tc := range []struct {
		month      time.Month
		day, hours int
	}{{3, 8, 23}, {11, 1, 25}} {
		t.Run(tc.month.String(), func(t *testing.T) {
			dir, f := clockTestDir(t), ledgerPhone()
			mono := fakeMono(t)
			start := time.Date(2026, tc.month, tc.day, 0, 0, 0, 0, zone)
			p := newPuEngine(dir, f.env())
			if p.tick(start) == nil {
				t.Fatal("初始基线")
			}
			p.flush(start)
			f.ctr[f.route] = [2]uint64{10 + mib, 7}
			now := start.Add(4 * time.Hour).In(time.FixedZone("travel", 9*3600))
			*mono += 4 * time.Hour
			p = newPuEngine(dir, f.env())
			if p.tick(now) == nil {
				t.Fatal("换区重启失败")
			}
			p.flush(now)
			d, ok := puLoadDay(dir, start.Format("20060102"))
			if !ok || d.DayStart != start.Unix() || d.DayEnd-d.DayStart != int64(tc.hours*3600) {
				t.Fatalf("日界错误 %+v", d)
			}
			if err := os.Remove(puStatePath(dir)); err != nil {
				t.Fatal(err)
			}
			// 冷启动，即便 run 已被清空，首拍前仍应按原计费时区读账。
			r := newPuEngine(dir, f.env()).report("today", now)
			if r["billing_timezone"] != zone.String() || r["since"] != start.Unix() || r["totals"].(map[string]puRxTx)["cellular"].Total != mib {
				t.Fatalf("换区或夏令时更改了账期 %+v", r)
			}
		})
	}
}

func TestPuCoverageFirstSecond(t *testing.T) {
	c := puCoverage{From: calCycle.Unix(), FromNsec: 1, Through: calNow.Unix()}
	if _, full, _ := calWindowStart(calCycle, nil, "", calNow, c); full {
		t.Fatal("首秒中途开始也不能证明全周期覆盖")
	}
}
