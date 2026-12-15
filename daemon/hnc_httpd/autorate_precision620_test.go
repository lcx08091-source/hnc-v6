package main

import (
	"testing"
	"time"
)

func TestAutorateKbitInitialAndIdleTargets620(t *testing.T) {
	s, _ := autoFixture(t, true)
	for _, tc := range []struct {
		downMin, downMax, upMin, upMax       string
		startDown, startUp, idleDown, idleUp float64
	}{
		{"5.006", "10.004", "2.004", "4.006", 9.006, 3.606, 7.505, 3.005},
		{"1", "5", "1", "2", 5, 2, 5, 2},
	} {
		r := actionAutorateSet(s, map[string]string{
			"autorate_enabled": "true",
			"down_min_mbps":    tc.downMin, "down_max_mbps": tc.downMax,
			"up_min_mbps": tc.upMin, "up_max_mbps": tc.upMax,
		})
		if !r.OK {
			t.Fatal(r)
		}
		start := s.autorate.Snapshot()
		idle := newAutorateCtl(s.hncDir).Snapshot()
		if start.CurDownMbps != tc.startDown || start.CurUpMbps != tc.startUp ||
			idle.CurDownMbps != tc.idleDown || idle.CurUpMbps != tc.idleUp {
			t.Errorf("%+v 保存 %.3f/%.3f，重启 %.3f/%.3f Mbps", tc, start.CurDownMbps, start.CurUpMbps, idle.CurDownMbps, idle.CurUpMbps)
		}
	}
}

// 设置页以 1 kbit/s 为步长。用窄至一个取值的上下界检查每次目标重算。
// 真实配置与仲裁器读写，接口和内核队列只用内存替身。
func TestAutorateKbitBoundsSurviveRestart620(t *testing.T) {
	s, k := autoFixture(t, true)
	r := actionAutorateSet(s, map[string]string{
		"autorate_enabled": "true",
		"down_min_mbps":    "5.006", "down_max_mbps": "5.006",
		"up_min_mbps": "2.004", "up_max_mbps": "2.004",
	})
	if !r.OK || r.Status != actionStatusVerified {
		t.Fatal(r)
	}
	check := func(stage string, c *autorateCtl) {
		t.Helper()
		st := c.Snapshot()
		if st.CurDownMbps != 5.006 || st.CurUpMbps != 2.004 {
			t.Errorf("%s 目标越界 %.3f/%.3f Mbps", stage, st.CurDownMbps, st.CurUpMbps)
		}
		d, u := k.rate(hnc07Down, 1), k.rate(hnc07Up, 1)
		if d != kbpsToBytesPerSec(5006) || u != kbpsToBytesPerSec(2004) {
			t.Errorf("%s 下发 %d/%d B/s，应为 5006/2004 kbit/s", stage, d, u)
		}
	}
	check("保存", s.autorate)

	withAutorateTestHooks(t)
	now := time.Unix(1770000000, 0)
	autorateNowFn = func() time.Time { return now }
	autorateReadNetDevFn = func() ([]byte, error) {
		return formatSyntheticProcNetDev(hnc07Iface, 1000, 1000, "rmnet_data0", 5000, 5000), nil
	}
	s.autorateStep(s.autorate.Config())
	now = now.Add(2 * time.Second)
	s.autorateStep(s.autorate.Config())
	if got := s.autorate.Snapshot().State; got != "idle_traffic" {
		t.Fatalf("未完成低流量采样 %s", got)
	}
	check("采样", s.autorate)

	restarted := &server{hncDir: s.hncDir, autorate: newAutorateCtl(s.hncDir)}
	restarted.autorate.bindServer(restarted)
	t.Cleanup(func() { rootShaperArbiterRegistry.Delete(restarted) })
	a := restarted.shaperArbiter()
	hnc07HookArbiter(a, k, nil)
	k.put(hnc07Down, 1, DefaultHTBRootRateBps)
	k.put(hnc07Up, 1, DefaultHTBRootRateBps)
	if _, err := a.ReplayAfterRestoreErr(now, hnc07Iface); err != nil {
		t.Fatal(err)
	}
	check("重启重放", restarted.autorate)
	if snapshot := a.Snapshot(); snapshot.AutorateRawDownMbps != 5.006 || snapshot.AutorateRawUpMbps != 2.004 {
		t.Fatalf("仲裁原始目标丢失精度: %+v", snapshot)
	}
}
