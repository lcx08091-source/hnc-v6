package main

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// 日账、计数器差分和转发诊断均用固定读数，严禁访问真实接口或规则。
func ledgerPhone() *puFake {
	return &puFake{boot: "A", route: "rmnet_data0", sim: puSIM{Slot: 1, Carrier: "A", SubID: 1},
		ctr: map[string][2]uint64{"rmnet_data0": {10, 7}, "lo": {11, 11}}}
}

func TestCalForwardContinuity(t *testing.T) {
	uid := loadFixture(t, "android13_uid.txt", keepTether)
	for _, tc := range []struct {
		name   string
		v4, v6 [3]int
		valid  bool
	}{
		{"dual", [3]int{40, 62, 84}, [3]int{10, 32, 54}, true},
		{"only4", [3]int{40, 84, 128}, [3]int{-1, -1, -1}, true},
		{"only6", [3]int{-1, -1, -1}, [3]int{40, 84, 128}, true},
		{"reset4", [3]int{40, 4, 48}, [3]int{10, 10, 10}, false},
		{"reset6", [3]int{10, 10, 10}, [3]int{40, 4, 48}, false},
		{"miss4", [3]int{40, 62, -1}, [3]int{10, 32, 54}, false},
		{"miss6", [3]int{40, 62, 84}, [3]int{10, 32, -1}, false},
		{"policy", [3]int{40, 62, 84}, [3]int{10, 32, 54}, false},
		{"middle", [3]int{40, 62, 84}, [3]int{10, -1, 54}, false},
		{"first", [3]int{-1, 62, 84}, [3]int{10, 32, 54}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var snaps [3]calSnap
			for i := range snaps {
				s := &snaps[i]
				s.T = calNow.Add(time.Duration(i-2) * 2 * time.Hour).Unix()
				s.HsOK, s.HsIface, s.HsBytes = true, "wlan2", uint64(44*i)*mib
				if tc.v4[i] >= 0 {
					s.FwdV4OK, s.FwdV4 = true, uint64(tc.v4[i])*mib
				}
				if tc.v6[i] >= 0 {
					s.FwdV6OK, s.FwdV6 = true, uint64(tc.v6[i])*mib
				}
			}
			if tc.name == "policy" {
				snaps[1].FwdV6Policy = true
			}
			w := calLiveWindow(snaps[:2], snaps[2], uid)
			var r calResult
			calMergeOffload(&r, w)
			if w == nil || w.NetstatsTether != 88*mib || w.HotspotBytes == nil || *w.HotspotBytes != 88*mib ||
				tc.valid != (w.FwdGapPct != nil) || w.FwdGapPct != nil && *w.FwdGapPct != 0 || r.OffloadKind == "bpf" {
				t.Fatalf("窗口 %+v，分流 %s", w, r.OffloadKind)
			}
		})
	}
}

func TestPuMissingInterface(t *testing.T) {
	const name = "rmnet_data0"
	for _, mode := range []string{"missing", "restart", "new_index", "reset", "new_boot"} {
		t.Run(mode, func(t *testing.T) {
			dir, f := clockTestDir(t), ledgerPhone()
			if r := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim1_gb": "1", "use_netstats": "off"}, calNow); !r.OK {
				t.Fatal(r)
			}
			idx := 19
			env := f.env()
			env.ifindex = func(s string) int {
				if s == name {
					return idx
				}
				return 1
			}
			p := newPuEngine(dir, env)
			sample := func(i int) {
				now := calNow.Add(time.Duration(i) * time.Minute)
				if p.tick(now) == nil {
					t.Fatalf("读数 %d 失败，%s", i, p.lastErr)
				}
				p.flush(now)
			}
			f.ctr[name] = [2]uint64{2 * puGiB, 3 * puGiB}
			sample(0)
			delete(f.ctr, name)
			sample(1)
			sample(2)
			f.ctr[name] = [2]uint64{2 * mib, 5 * mib}
			switch mode {
			case "missing", "restart":
				f.ctr[name] = [2]uint64{2*puGiB + 2*mib, 3*puGiB + 5*mib}
			case "new_index":
				idx = 35
			case "new_boot":
				f.boot = "B"
			}
			if mode != "missing" {
				p = newPuEngine(dir, env)
			}
			sample(3)
			now := calNow.Add(3 * time.Minute)
			got := p.report("cycle", now)["totals"].(map[string]puRxTx)["cellular"]
			if got.Total != 7*mib || p.checkAlerts(now) != 0 {
				t.Fatalf("只增加了 7 MiB，实际 %+v", got)
			}
		})
	}
}

func TestPuInvalidLedgerRecovery(t *testing.T) {
	date := "20260929"
	for _, bad := range []string{`"wifi":[2,1]`, `"cell":null`, `"cell":{"1|A":null}`, `"cell":{"1|A":[100]}`, `"cell":{"1|A":[1,2,3]}`,
		`"cell":{"1|A":[1,null]}`, `"cell":{},"wifi":null`, `"cell":{},"hours":{"7":null}`, `"cell":{},"hours":{"7":{"cell":[0]}}`, `"cell":{},"local_cell_by_sim":null`} {
		t.Run(bad, func(t *testing.T) {
			dir := clockTestDir(t)
			raw := fmt.Sprintf(`{"date":"%s",%s}`, date, bad)
			path := puDayPath(dir, date)
			writeFileT(t, path, raw)
			f := ledgerPhone()
			if r := newPuEngine(dir, f.env()).report("cycle", calNow); r["error"] != "usage_unavailable" {
				t.Error("损坏的日账未报错")
			}
			if r := actionPhoneUsageSetAt(dir, map[string]string{"anchor_sim1_gb": "0.25"}, calNow); r.OK {
				t.Error("损坏日账完成了校准")
			}
			d := newPuDay(date)
			d.Cell["1|A"] = [2]uint64{120 * mib, 0}
			if err := puSaveDay(dir, d); err != nil {
				t.Fatal(err)
			}
			before := readFileStr(path)
			for _, state := range []string{puStatePath(dir) + ".pending", puBootPath(dir)} {
				s := fmt.Sprintf(`{"at":%d,"pending_days":[%s]}`, calNow.Unix()-1, raw)
				writeFileT(t, state, s)
				p := newPuEngine(dir, f.env())
				if p.tick(calNow) != nil {
					t.Errorf("接受了损坏的 %s", state)
				}
				p.flush(calNow)
				if readFileStr(path) != before || readFileStr(state) != s {
					t.Fatal("恢复覆盖了原件")
				}
				if err := os.Remove(state); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	for _, raw := range []string{`{"cell":{}}`, `{"date":"20260929","cell":{"1|A":[0,0]}}`} {
		if d := puDecodeDay([]byte(raw), date); d == nil {
			t.Errorf("合法的旧版零值 %s 不可读", raw)
		}
	}
}

func TestPuSnapshotOrder(t *testing.T) {
	for _, kind := range []string{"old", "old_new_boot", "only_pending", "only_boot", "newer_pending"} {
		t.Run(kind, func(t *testing.T) {
			dir, f := clockTestDir(t), ledgerPhone()
			mono := fakeMono(t)
			p := newPuEngine(dir, f.env())
			start := time.Date(2026, 9, 30, 23, 57, 0, 0, time.UTC)
			state := puStatePath(dir)
			var candidate string
			for i, n := range []uint64{0, 80, 120} {
				at := start.Add(time.Duration(i) * time.Minute)
				*mono = time.Hour + at.Sub(start)
				f.ctr[f.route] = [2]uint64{n*mib + 10, 7}
				if p.tick(at) == nil {
					t.Fatal("采样失败")
				}
				if i == 1 || i == 2 && kind == "newer_pending" {
					p.mu.Lock()
					_, err := p.saveStateLocked(at)
					p.mu.Unlock()
					if err != nil {
						t.Fatal(err)
					}
					candidate = readFileStr(state + ".pending")
					if i == 2 {
						break
					}
				}
				p.flush(at)
			}
			if kind == "only_pending" || kind == "only_boot" {
				if err := os.Remove(state); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "only_boot" {
				writeFileT(t, puBootPath(dir), candidate)
			} else {
				writeFileT(t, state+".pending", candidate)
			}
			if kind == "old_new_boot" {
				f.boot = "B"
				f.ctr[f.route] = [2]uint64{}
			}
			p = newPuEngine(dir, f.env())
			now := start.Add(3 * time.Minute)
			*mono = time.Hour + now.Sub(start)
			if p.tick(now) == nil {
				t.Fatal(p.lastErr)
			}
			p.flush(now)
			y, _ := puLoadDay(dir, "20260930")
			d, _ := puLoadDay(dir, "20261001")
			if y.Cell["1|A"][0] != 120*mib || d.Cell["1|A"][0] != 0 {
				t.Fatalf("昨日应有 120 MiB，今日应为 0，实际 %v 和 %v", y.Cell, d.Cell)
			}
		})
	}
}
