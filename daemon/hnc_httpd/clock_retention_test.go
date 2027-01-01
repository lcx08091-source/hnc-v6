package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func ledgerClocks(t *testing.T) (*time.Duration, *time.Duration, *bool) {
	t.Helper()
	mono := fakeMono(t)
	boot, auto := 2*time.Hour, false
	oldBoot, oldAuto := clockBootUp, clockAutoTime
	clockBootUp = func() time.Duration { return boot }
	clockAutoTime = func() (bool, bool) { return auto, true }
	t.Cleanup(func() { clockBootUp, clockAutoTime = oldBoot, oldAuto })
	return mono, &boot, &auto
}

func TestClockRetentionDate(t *testing.T) {
	base := time.Date(2026, 9, 30, 23, 55, 0, 0, time.UTC)
	for _, days := range []int{0, 3, 7, 32, 91, 400} {
		for _, order := range []string{"guard", "flush_first", "restart"} {
			t.Run(fmt.Sprintf("%dd/%s", days, order), func(t *testing.T) {
				dir := clockTestDir(t)
				mono, boot, _ := ledgerClocks(t)
				before := map[string]string{}
				for _, k := range []int{1, appUsageKeepDays, puKeepDays, fgKeepDays} {
					date := base.AddDate(0, 0, -k).Format("20060102")
					var path string
					switch k {
					case appUsageKeepDays:
						path = appUsagePath(dir, date)
					case fgKeepDays:
						path = fgDayPath(dir, date)
					default:
						path = puDayPath(dir, date)
					}
					before[path] = fmt.Sprintf(`{"date":"%s","cell":{"1|A":[17,19]}}`, date)
					writeFileT(t, path, before[path])
				}
				fg := newFgModel()
				fg.dir = dir
				s, p := &server{hncDir: dir}, newPuEngine(dir, ledgerPhone().env())
				if p.tick(base) == nil {
					t.Fatal("基准失败")
				}
				p.flush(base)
				if order == "restart" {
					clockForget(dir)
					p = newPuEngine(dir, ledgerPhone().env())
				}
				*mono += time.Minute
				*boot += time.Minute
				// 墙钟前进 300 秒恰好越过午夜，但实际仅经过一分钟。
				wall := base.AddDate(0, 0, days).Add(5 * time.Minute)
				flush := func(at time.Time) { s.appUsageFlush(at); p.flush(at); fg.flush(at) }
				if order == "flush_first" {
					flush(wall)
				}
				if p.tick(wall) != nil {
					t.Error("接受了未确认的新日")
				}
				flush(wall)
				clockForget(dir)
				flush(wall)
				if clockHighWater(dir) != base.Unix() {
					t.Error("未来时间污染高水位")
				}
				*mono += time.Minute
				*boot += time.Minute
				corrected := base.Add(2 * time.Minute)
				if p.tick(corrected) == nil {
					t.Fatal("校时后无法恢复")
				}
				flush(corrected)
				for path, want := range before {
					if got := readFileStr(path); got != want {
						t.Errorf("历史文件 %s 被提前清理或改写", filepath.Base(path))
					}
				}
			})
		}
	}
}

func TestClockRetentionConfirmed(t *testing.T) {
	for _, mode := range []string{"uptime", "reboot", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			dir := clockTestDir(t)
			mono, boot, auto := ledgerClocks(t)
			base := calNow
			path := puDayPath(dir, base.AddDate(0, 0, -1).Format("20060102"))
			writeFileT(t, path, "keep")
			if mode == "legacy" {
				writeFileT(t, filepath.Join(dir, "data", "clock_hwm"), fmt.Sprint(base.Unix()))
			} else {
				clockNote(dir, base)
			}
			clockForget(dir)
			p := newPuEngine(dir, ledgerPhone().env())
			now := base.AddDate(0, 0, 401)
			if mode == "uptime" {
				*boot += now.Sub(base)
			} else {
				*boot = time.Minute
				*auto = true
				p.flush(now)
				if readFileStr(path) != "keep" {
					t.Fatal("未核实关机期间经过时间就清理")
				}
				*boot += 15 * time.Minute
				*mono += 15 * time.Minute
				now = now.Add(15 * time.Minute)
			}
			p.flush(now)
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("合法过期历史未清理，%v", err)
			}
		})
	}
}

func TestClockQuotaCorrection(t *testing.T) {
	for _, minutes := range []int{5, 14, 72 * 60} {
		t.Run(fmt.Sprint(minutes), func(t *testing.T) {
			f := newFixture(t)
			t.Cleanup(func() { clockForget(f.dir) })
			mono, boot, _ := ledgerClocks(t)
			origin := at(30, 23, 54)
			if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "1", "action": "block"}); !r.OK {
				t.Fatal(r)
			}
			f.writeDevices(map[string][2]int64{tMAC: {20, 0}})
			f.c.tick(origin)
			f.writeDevices(map[string][2]int64{tMAC: {20 + 2*bytesPerGB, 0}})
			for _, m := range []int{1, 1 + minutes, 3} {
				*mono += time.Minute
				*boot += time.Minute
				f.c.tick(origin.Add(time.Duration(m) * time.Minute))
				_, view := hnc04View(t, f.c, tMAC)
				if !f.rules[tMAC].Blocked || view["used_month"] != uint64(2*bytesPerGB) {
					t.Fatalf("偏移 %d 分钟，既有配额或拦截丢失 %+v", m, view)
				}
			}
			*mono += 3 * time.Minute
			*boot += 3 * time.Minute
			f.c.tick(origin.Add(6 * time.Minute))
			if f.rules[tMAC].Blocked {
				t.Fatal("真实过期后未恢复")
			}
		})
	}
}

func TestPhoneSuspendDelta(t *testing.T) {
	for _, sec := range []int{0, 599, 600, 601, 620, 1200} {
		t.Run(fmt.Sprint(sec), func(t *testing.T) {
			dir, f := clockTestDir(t), ledgerPhone()
			mono, boot, _ := ledgerClocks(t)
			now := calNow
			if r := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim1_gb": "0.1", "use_netstats": "off"}, now); !r.OK {
				t.Fatal(r)
			}
			env := f.env()
			env.ifindex = func(string) int { return 34 }
			p := newPuEngine(dir, env)
			if p.tick(now) == nil {
				t.Fatal("基准失败")
			}
			p.flush(now)
			for i, delta := range []uint64{128 * mib, 4096} {
				elapsed := time.Minute
				if i == 0 {
					elapsed += time.Duration(sec) * time.Second
				} else {
					p = newPuEngine(dir, env)
				}
				now = now.Add(elapsed)
				*mono += time.Minute
				*boot += elapsed
				v := f.ctr[f.route]
				v[0] += delta
				f.ctr[f.route] = v
				if p.tick(now) == nil {
					t.Errorf("挂起 %d 秒后丢失样本", sec)
				}
				p.flush(now)
			}
			got := p.report("cycle", now)["totals"].(map[string]puRxTx)["cellular"]
			if got.Total != 128*mib+4096 || p.checkAlerts(now) != 1 || p.checkAlerts(now) != 0 {
				t.Fatalf("应收 134221824 B 且只提醒一次，实际 %+v", got)
			}
		})
	}
}

// 查询可先于首拍或清理。未核实的下一期不能把仍有效的上一期用量显示为零。
func TestClockPhoneWindowPending(t *testing.T) {
	dir, f := clockTestDir(t), ledgerPhone()
	mono, boot, _ := ledgerClocks(t)
	origin := time.Date(2026, 9, 30, 23, 53, 0, 0, calTZ)
	p := newPuEngine(dir, f.env())
	if p.tick(origin) == nil {
		t.Fatal("初始基线")
	}
	*mono += time.Minute
	*boot += time.Minute
	f.ctr[f.route] = [2]uint64{10 + puGiB, 7}
	last := origin.Add(time.Minute)
	if p.tick(last) == nil {
		t.Fatal("累计流量")
	}
	p.flush(last)
	*mono += time.Minute
	*boot += time.Minute
	for _, jump := range []time.Duration{7 * time.Minute, 400 * 24 * time.Hour} {
		for _, cold := range []bool{false, true} {
			if cold {
				clockForget(dir)
				p = newPuEngine(dir, f.env())
			}
			now := last.Add(jump)
			r := p.report("cycle", now)
			if r["since"] != puCycleStart(last, 1).Unix() || r["sources"].(map[string]any)["clock_pending"] != true ||
				r["totals"].(map[string]puRxTx)["cellular"].Total != puGiB {
				t.Errorf("跳变 %v，冷读 %v，账期或用量丢失 %+v", jump, cold, r)
			}
			if clockHighWater(dir) > last.Unix() {
				t.Fatal("查询推进了高水位")
			}
		}
	}
	if r := p.report("cycle", last.Add(time.Minute)); r["sources"].(map[string]any)["clock_pending"] != nil {
		t.Fatal("校正后未解除提示")
	}
}

// 手动拨到次日与经过一夜是两种输入。后者即使进程重启也应恢复手动限速。
func TestScheduleWallOnlyAndElapsedOvernight(t *testing.T) {
	f := policyNight(t, true)
	f.tickExpect(at(28, 22, 0), 1, "临时规则已启用")
	f.newCtl()
	// 有意只调墙钟，开机时间保持不变。
	f.c.tick(at(29, 7, 5))
	if f.rules[tMAC] != (limitRule{DownKbit: 2000, UpKbit: 1000}) {
		t.Fatalf("未核实的跨日提前撤销时段规则 %+v", f.rules[tMAC])
	}
	f.tickAt(at(29, 7, 5))
	if f.rules[tMAC] != (limitRule{DownKbit: 10000, UpKbit: 5000}) {
		t.Fatalf("真实经过一夜后未恢复手动规则 %+v", f.rules[tMAC])
	}
}
