package main

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 一次意外写入中断后，不能把存在但不可读的日账当作空白新日账。
// 恢复原文件后应补上相对于上一次持久快照的完整增量。
func TestPuDamagedDay630(t *testing.T) {
	for name, contents := range map[string]string{
		"truncated": `{"date":"20260930","cell":{`,
		"wrong-day": `{"date":"20260929","cell":{"2|B":[41943040,0]}}`,
		"nil":       "null",
	} {
		t.Run(name, func(t *testing.T) {
			dir, e, _, _ := usageDual630(t)
			rx := uint64(1 + 80*mib)
			e.env.readNetDev = func() ([]byte, error) { return fakeNetDev(map[string][2]uint64{"rmnet_data0": {rx, 0}}), nil }
			start := calNow.Add(-2 * time.Minute)
			e.tick(start)
			e.flush(start)
			file := puDayPath(dir, "20260930")
			orig, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			restart := newPuEngine(dir, e.env)
			rx += 8 * mib
			restart.tick(calNow.Add(-time.Minute))
			restart.flush(calNow.Add(-time.Minute))
			if got, err := os.ReadFile(file); err != nil || string(got) != contents {
				t.Errorf("replaced unreadable ledger: %s, %v", got, err)
			}
			if r := restart.report("cycle", calNow); r["ok"] != false {
				t.Error("presented an incomplete bill as current")
			}
			if err := os.WriteFile(file, orig, 0600); err != nil {
				t.Fatal(err)
			}
			rx += 4 * mib
			restart.tick(calNow)
			restart.flush(calNow)
			if d, _ := puLoadDay(dir, "20260930"); d.Cell["2|B"][0] != 92*mib {
				t.Errorf("recovery total=%d, want 92 MiB", d.Cell["2|B"][0])
			}
		})
	}
}

// 固定种子驱动多个跨日、接口重建和进程重启场景。每次输入是已知的流量增量。
// 模拟手机重启时清空 run，实际时间只随测试进程流逝。
func TestPuMixedRestarts630(t *testing.T) {
	mono := fakeMono(t)
	const seed = 6300189
	rng := rand.New(rand.NewSource(seed))
	dir := t.TempDir()
	defer clockForget(dir)
	run := filepath.Join(dir, "run")
	for _, d := range []string{run, filepath.Join(dir, "data")} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	const iface = "rmnet_data0"
	f := &puFake{boot: "boot-0", sim: puSIM{Slot: 1, Carrier: "A"}, route: iface, ctr: map[string][2]uint64{iface: {1024, 1024}}}
	index := 1
	env := f.env()
	env.ifindex = func(string) int { return index }
	e := newPuEngine(dir, env)
	start := time.Date(2026, 9, 30, 23, 35, 0, 0, calNow.Location())
	e.tick(start)
	e.flush(start)
	totals := map[string][2]uint64{}
	events := map[string]int{}
	for step := 1; step <= 72; step++ {
		*mono += time.Minute
		now := start.Add(time.Duration(step) * time.Minute)
		day := now.Format("20060102")
		cur := f.ctr[iface]
		switch rng.Intn(6) {
		case 0:
			events["boot"]++
			if err := os.Rename(run, run+fmt.Sprintf(".old-%d", step)); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(run, 0700); err != nil {
				t.Fatal(err)
			}
			f.boot = fmt.Sprintf("boot-%d", step)
			e = newPuEngine(dir, env)
			cur = [2]uint64{}
		case 1:
			events["process"]++
			e = newPuEngine(dir, env)
		case 2:
			events["iface"]++
			index++
			cur = [2]uint64{}
		}
		delta := [2]uint64{uint64(1 + rng.Intn(8*mib)), uint64(rng.Intn(4 * mib))}
		sum := totals[day]
		for k := range sum {
			cur[k] += delta[k]
			sum[k] += delta[k]
		}
		totals[day] = sum
		f.ctr[iface] = cur
		if got := e.tick(now)["cell"]; got != delta {
			t.Fatalf("seed %d step %d delta %v want %v", seed, step, got, delta)
		}
		restore := func() {}
		if step != 72 {
			switch rng.Intn(5) {
			case 0:
				if _, err := os.Stat(puDayPath(dir, day)); err == nil {
					events["day"]++
					restore = puBlockWrite630(t, puDayPath(dir, day))
				}
			case 1:
				if _, err := os.Stat(puStatePath(dir)); err == nil {
					events["state"]++
					restore = puBlockWrite630(t, puStatePath(dir))
				}
			}
		}
		e.flush(now)
		restore()
		days, err := e.days(start, now)
		if err != nil || len(days) != len(totals) {
			t.Fatalf("seed %d step %d days %v error %v", seed, step, days, err)
		}
		for _, d := range days {
			if d.Cell["1|A"] != totals[d.Date] {
				t.Fatalf("seed %d step %d day %s got %v want %v", seed, step, d.Date, d.Cell, totals[d.Date])
			}
		}
	}
	t.Logf("seed=%d events=%v", seed, events)
	for day, want := range totals {
		if d, ok := puLoadDay(dir, day); !ok || d.Cell["1|A"] != want {
			t.Errorf("seed %d day %s disk=%v want=%v", seed, day, d.Cell, want)
		}
	}
}

// 选中“今天”时仍须读取整个套餐周期。损坏历史使校准与告警都没有可信基准。
func TestPuIncompleteCycle630(t *testing.T) {
	dir, e, c, events := usageDual630(t)
	before := calNow.Add(-2 * time.Minute)
	if r := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim2_gb": "0.05", "use_netstats": "auto"}, before); !r.OK {
		t.Fatal(r)
	}
	const damaged = "{"
	path := puDayPath(dir, "20260929")
	if err := os.WriteFile(path, []byte(damaged), 0600); err != nil {
		t.Fatal(err)
	}
	legacy := puLegacyDayPath(dir, "20260929")
	if err := os.WriteFile(legacy, []byte(`{"date":"20260929","cell":{"2|B":[1048576,0]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	e.env.readNetDev = func() ([]byte, error) { return fakeNetDev(map[string][2]uint64{"rmnet_data0": {1 + 80*mib, 0}}), nil }
	e.tick(calNow)
	e.flush(calNow)
	if r := e.report("today", calNow); r["ok"] != false || r["error"] != "usage_unavailable" {
		t.Fatalf("partial cycle accepted: %v", r)
	}
	c.check(calNow, e)
	if r := c.result(); r == nil || r.Status != "unavailable" || r.Reason != "local_ledger_unavailable" {
		t.Fatalf("calibration=%+v", r)
	}
	if n := e.checkAlerts(calNow); n != 0 || len(*events) != 0 {
		t.Fatalf("partial ledger fired alerts: %+v", *events)
	}
	if r := actionPhoneUsageSetAt(dir, map[string]string{"anchor_sim2_gb": "1", "plan_sim2_gb": "4"}, calNow); r.OK || r.Error != "usage_unavailable" {
		t.Fatalf("accepted anchor: %+v", r)
	}
	if cfg := puLoadConfig(dir); cfg.PlanGB["2"] != 0.05 || len(cfg.AnchorAt) != 0 {
		t.Fatalf("overwrote saved settings: %+v", cfg)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != damaged {
		t.Fatalf("migration overwrote original: %q %v", b, err)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("legacy repair source lost", err)
	}
	good := newPuDay("20260929")
	good.Cell["2|B"] = [2]uint64{4 * mib, 0}
	if err := puSaveDay(dir, good); err != nil {
		t.Fatal(err)
	}
	if n := e.checkAlerts(calNow); n != 1 || len(*events) != 1 {
		t.Fatalf("alert after repair: %+v", *events)
	}
	if r := e.report("today", calNow)["by_sim"].([]map[string]any)[1]; r["cycle_used"] != uint64(84*mib) {
		t.Fatalf("restored cycle: %v", r)
	}
}
