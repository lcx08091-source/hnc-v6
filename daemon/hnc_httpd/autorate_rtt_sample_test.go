package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"
)

// 只使用内存中的虚拟网卡和整形器。相隔不足一秒的两轮更新可复现更新时间相同的情形。
func TestAutorateRTTFailureStopsLiveReading(t *testing.T) {
	withAutorateTestHooks(t)
	k := newHNC07Kernel()
	hnc07Install(t, k)
	dir := hnc07Env(t, false, "", "")
	ctl := newAutorateCtl(dir)
	cfg := defaultAutorateConfig()
	cfg.Enabled = true
	ctl.cfg = cfg
	ctl.syncStatusConfigLocked(cfg)
	ctl.st.CurDownMbps = 100
	ctl.st.CurUpMbps = 40
	s := &server{hncDir: dir, autorate: ctl}
	arb := s.shaperArbiter()
	t.Cleanup(func() { rootShaperArbiterRegistry.Delete(s) })
	hnc07HookArbiter(arb, k, nil)
	arb.expressNotifyFn = func(int, int) {}

	now := time.Now().Truncate(time.Second)
	probeOK := true
	var sent uint64
	autorateInspectIfaceFn = func(string) autorateIfaceState { return autorateIfaceState{Exists: true, FlagUp: true, HasIPv4: true} }
	autorateNowFn = func() time.Time { return now }
	autorateReadNetDevFn = func() ([]byte, error) {
		return formatSyntheticProcNetDev(hnc07Iface, 1000, sent, "rmnet_data0", 9000, 5000), nil
	}
	autorateProbeRTTFn = func(string, []string, *int) (float64, bool) { return 24, probeOK }
	sample := func(bytes uint64) {
		sent += bytes
		now = now.Add(200 * time.Millisecond)
		s.autorateStep(cfg)
	}
	api := func() map[string]any {
		w := httptest.NewRecorder()
		s.apiAutorate(w, httptest.NewRequest(http.MethodGet, "/api/autorate", nil))
		var got map[string]any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("自适应状态接口不可读 %s", w.Body.String())
		}
		return got
	}

	sample(0)
	sample(1000000)
	first := api()
	if first["rtt_ms"] != 24.0 || !s.isBlackboxRTTProbeActive() {
		t.Fatalf("第一次有效采样丢失 %+v", first)
	}
	probeOK = false
	sample(1000000)
	lost := api()
	if lost["rtt_ms"] != 0.0 || s.isBlackboxRTTProbeActive() {
		t.Fatalf("探测失败，黑匣子或接口仍把上次读数当实时延迟 %+v", lost)
	}
	if first["rtt_sample_ok"] != true || lost["rtt_sample_ok"] != false || first["rtt_sampled_at"] != float64(now.Unix()) ||
		first["rtt_sampled_at"] != lost["rtt_sampled_at"] || first["updated_at"] != lost["updated_at"] || lost["last_rtt_ms"] != 24.0 {
		t.Fatalf("同秒失败快照不符合预期 first=%+v lost=%+v", first, lost)
	}
	if ctl.st.RTTMs != 24 || ctl.st.BaseRTTMs != 24 {
		t.Fatalf("读取公开状态改变了内部基线 %+v", ctl.st)
	}
	probeOK = true
	sample(1000000)
	if recovered := api(); recovered["rtt_ms"] != 24.0 || recovered["rtt_sample_ok"] != true || !s.isBlackboxRTTProbeActive() {
		t.Fatalf("新样本未恢复当前状态 %+v", recovered)
	}
	sample(0)
	if idle := api(); idle["rtt_ms"] != 0.0 || idle["rtt_sample_ok"] != false || s.isBlackboxRTTProbeActive() {
		t.Fatalf("低流量待机不应显示实时读数 %+v", idle)
	}
}

func TestAutorateRTTSnapshotValidity(t *testing.T) {
	now := time.Now().Unix()
	for _, tc := range []struct {
		name    string
		state   string
		at      int64
		success bool
		valid   bool
	}{
		{"正常", "active", now, true, true},
		{"退避", "backoff", now, true, true},
		{"同秒探测失败", "active", now, false, false},
		{"控制器刚更新但读数过期", "active", now - v6BlackboxAutorateMaxAgeSec - 1, true, false},
		{"系统时钟回拨", "active", now + 60, true, false},
		{"写入失败", "apply_failed", now, true, false},
		{"休眠", "sleeping", now, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctl := &autorateCtl{st: autorateStatus{
				State: tc.state, Enabled: true, UpdatedAt: now,
				RTTMs: 84, BaseRTTMs: 24, DeltaRTTMs: 60, RTTSampleOK: tc.success, RTTSampledAt: tc.at,
			}}
			s := &server{autorate: ctl}
			got := ctl.Snapshot()
			if got.RTTSampleOK != tc.valid || s.isBlackboxRTTProbeActive() != tc.valid {
				t.Fatalf("实时状态与黑匣子不一致 %+v", got)
			}
			if tc.valid && (got.RTTMs != 84 || got.DeltaRTTMs != 60) || !tc.valid && (got.RTTMs != 0 || got.DeltaRTTMs != 0 || got.LastRTTMs != 84) {
				t.Fatalf("未区分实时与历史读数 %+v", got)
			}
			if ctl.st.RTTMs != 84 || ctl.st.DeltaRTTMs != 60 || got.BaseRTTMs != 24 {
				t.Fatalf("读取公开快照修改了滤波基线 %+v", ctl.st)
			}
		})
	}
}

func TestAutorateRTTConcurrentSnapshots(t *testing.T) {
	ctl := &autorateCtl{st: autorateStatus{
		State: "active", Enabled: true, BaseRTTMs: 25, RTTMs: 35, DeltaRTTMs: 10,
		RTTSampledAt: time.Now().Unix(), RTTSampleOK: true,
		Reflectors: []string{"local-test"},
	}}
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for range 1000 {
				got := ctl.Snapshot()
				if got.RTTSampleOK {
					if got.RTTMs != 35 || got.DeltaRTTMs != 10 || got.LastRTTMs != 0 {
						t.Errorf("读到多个采样代次的组合 %+v", got)
						return
					}
				} else if got.RTTMs != 0 || got.DeltaRTTMs != 0 || got.LastRTTMs != 35 {
					t.Errorf("历史样本参与当前判断 %+v", got)
					return
				}
				got.Reflectors[0] = "local-copy"
			}
		})
	}
	for i := range 500 {
		ctl.mu.Lock()
		ctl.st.RTTSampledAt = time.Now().Unix()
		ctl.st.RTTSampleOK = i%2 == 0
		ctl.mu.Unlock()
		runtime.Gosched()
	}
	wg.Wait()
	if ctl.st.RTTMs != 35 || ctl.st.Reflectors[0] != "local-test" {
		t.Fatalf("并发读取污染了内部状态 %+v", ctl.st)
	}
}
