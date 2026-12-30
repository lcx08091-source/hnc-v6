package main

import (
	"path/filepath"
	"testing"
	"time"
)

func expressRateServer(t *testing.T, dir string) *server {
	t.Helper()
	writeFileT(t, filepath.Join(dir, "run/hnc_state"), "ACTIVE:wlan2\n")
	writeFileT(t, filepath.Join(dir, "data/rules.json"), `{"devices":{}}`)
	writeFileT(t, filepath.Join(dir, "data/autorate.json"), `{"enabled":true,"down_min_mbps":10,"down_max_mbps":10,"up_min_mbps":4,"up_max_mbps":4}`)
	s := &server{hncDir: dir, jsonCache: newJSONFileCache(), autorate: newAutorateCtl(dir)}
	t.Cleanup(func() {
		rootShaperArbiterRegistry.Delete(s)
		v6Registry.Delete(s)
	})
	// 暂停消费者以便确定性检查回调提交的第一条任务，不等待定时巡检覆盖结果。
	s.v6State().express.dpRunning = true
	return s
}

func takeExpressRateJob(t *testing.T, e *vectorExpressEngine) expressDataplaneJob {
	t.Helper()
	e.dpMu.Lock()
	defer e.dpMu.Unlock()
	j := e.pendingDPJob
	if j == nil || !j.active || j.iface != "wlan2" || len(j.escortedMACs) != 1 {
		t.Fatalf("未收到活跃护航任务 %+v", j)
	}
	e.pendingDPJob = nil
	return *j
}

func TestExpressCommittedRootWhileAutorateDisables(t *testing.T) {
	s := expressRateServer(t, t.TempDir())
	e := s.v6State().express
	now := time.Now()
	e.Step(now, expressSignal620())
	j := takeExpressRateJob(t, e)
	if j.bgCeilKbps != 8500 || j.upBgCeilKbps != 3400 {
		t.Fatalf("自适应初始背景池 = %d/%d", j.bgCeilKbps, j.upBgCeilKbps)
	}
	// 手动关闭自适应时，根仲裁器成功回调先于控制器更新自身快照。
	for _, tc := range []struct {
		down, up, wantDown, wantUp int
	}{
		{0, 0, 850000, 0},
		{30000, 0, 25500, 0},
		{0, 20000, 850000, 17000},
		{10000, 1000000, 8500, 850000},
		{40000, 15000, 34000, 12750},
	} {
		s.notifyVectorExpressRootRateChanged(tc.down, tc.up)
		j = takeExpressRateJob(t, e)
		if j.bgCeilKbps != tc.wantDown || j.upBgCeilKbps != tc.wantUp {
			t.Errorf("根 %d/%d 的首条护航任务背景池 = %d/%d，预期 %d/%d", tc.down, tc.up, j.bgCeilKbps, j.upBgCeilKbps, tc.wantDown, tc.wantUp)
		}
	}
}
