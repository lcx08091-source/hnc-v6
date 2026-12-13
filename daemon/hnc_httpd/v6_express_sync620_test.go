package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func expressSignal620() []VectorExpressDeviceSignal {
	return []VectorExpressDeviceSignal{{MAC: "02:aa:bb:cc:dd:01", HasLiveCall: true}}
}
func expressReady620(t *testing.T) (*vectorExpressEngine, *http.ServeMux, string) {
	t.Helper()
	s, mux, dir := newV6TestMux(t)
	if err := os.WriteFile(filepath.Join(dir, "run", "hnc_state"), []byte("ACTIVE:wlan2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	e := s.v6State().express
	e.activityHook = func() (<-chan struct{}, Activity) {
		return nil, Activity{Known: true, HotspotActive: true, HotspotIface: "wlan2"}
	}
	e.nativeApplyFn = func(string, bool, uint32, int) error { return nil }
	e.mangleApplyFn = func(bool, string) error { return nil }
	e.signalHook = func(time.Time) []VectorExpressDeviceSignal { return expressSignal620() }
	e.fallbackCmdFn = func(string, string, ...string) (int, string) { return 14, "" }
	t.Cleanup(e.WaitDataplaneIdle)
	return e, mux, dir
}
func TestExpress620GETNoWrites(t *testing.T) {
	e, mux, dir := expressReady620(t)
	var calls atomic.Int32
	e.nativeApplyFn = func(string, bool, uint32, int) error { calls.Add(1); return nil }
	for range 3 {
		w := doV6JSONReq(t, mux, "GET", "/api/v6/express", "")
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
	}
	e.WaitDataplaneIdle()
	_, err := os.Stat(filepath.Join(dir, "run", "vector_express_state.json"))
	if e.isActive() || calls.Load() != 0 || !os.IsNotExist(err) {
		t.Errorf("GET 本身触发了护航 active=%v calls=%d stat=%v", e.isActive(), calls.Load(), err)
	}
}
func TestExpress620GuardMACChange(t *testing.T) {
	e, mux, dir := expressReady620(t)
	const url = "/api/v6/express"
	post := func(body string, want int) {
		t.Helper()
		w := doV6JSONReq(t, mux, "POST", url, body)
		if w.Code != want {
			t.Fatalf("状态 %d want %d, body %s", w.Code, want, w.Body.String())
		}
	}
	post(`{"forced_macs":["02:aa:bb:cc:dd:01"],"expected_forced_macs":[]}`, 200)
	post(`{"forced_macs":[],"expected_forced_macs":[]}`, 409)
	post(`{"forced_macs":[],"expected_forced_macs":null}`, 400)
	post(`{"forced_macs":["02:aa:bb:cc:dd:02"],"manual_macs":[]}`, 400)
	post(`{"forced_macs":[],"expected_forced_macs":["BAD"]}`, 400)
	post(`{"forced_macs":["02:AA:BB:CC:DD:02"],"expected_forced_macs":["02:AA:BB:CC:DD:01"]}`, 200)
	e.WaitDataplaneIdle()
	var cfg VectorExpressConfig
	raw, err := os.ReadFile(filepath.Join(dir, "data", "vector_express.json"))
	if err != nil || json.Unmarshal(raw, &cfg) != nil || len(cfg.ForcedMACs) != 1 || cfg.ForcedMACs[0] != "02:aa:bb:cc:dd:02" {
		t.Errorf("配置不符 %q %v", raw, err)
	}
}
func TestExpress620CASIsSerialized(t *testing.T) {
	e, mux, dir := expressReady620(t)
	var wg sync.WaitGroup
	var saved, rejected atomic.Int32
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := fmt.Sprintf(`{"expected_forced_macs":[],"forced_macs":["02:aa:bb:cc:dd:0%d"]}`, i)
			w := doV6JSONReq(t, mux, "POST", "/api/v6/express", body)
			switch w.Code {
			case 200:
				saved.Add(1)
			case 409:
				rejected.Add(1)
			default:
				t.Errorf("未预期的回执 %d %s", w.Code, w.Body.String())
			}
		}()
	}
	wg.Wait()
	e.WaitDataplaneIdle()
	var cfg VectorExpressConfig
	b, err := os.ReadFile(filepath.Join(dir, "data", "vector_express.json"))
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil || json.Unmarshal(b, &cfg) != nil || saved.Load() != 1 || rejected.Load() != 7 || len(cfg.ForcedMACs) != 1 || !expressStringSliceEqual(cfg.ForcedMACs, e.cfg.ForcedMACs) {
		t.Fatalf("并发名单丢失 %d/8 %q %v", saved.Load(), b, err)
	}
}
func TestExpress620ReadbackAndBoundedRetry(t *testing.T) {
	const ok = "VECTOR_EXPRESS=on\nVECTOR_APPLY_MODE=full\nVECTOR_VERIFY=verified\n"
	const down = "VECTOR_EXPRESS=on\nVECTOR_APPLY_MODE=down_only\nVECTOR_VERIFY=verified\n"
	for _, c := range []struct {
		name, status, mode string
		tcErr              error
		rc                 int
		out                string
		badMark            bool
	}{
		{"verified", "verified", "full", nil, 0, "", false},
		{"mangle", "failed", "", nil, 0, "", true},
		{"degraded", "partial", "down_only", errExpressDownOnly, 0, "", false},
		{"silent", "failed", "", errors.New("test"), 0, "", false},
		{"mixed", "failed", "", errors.New("test"), 0, ok + down, false},
		{"command_failed", "failed", "", errors.New("test"), 14, ok, false},
		{"proven", "verified", "full", errors.New("test"), 0, ok, false},
		{"no_uplink", "partial", "down_only", errors.New("test"), 8, down, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _, dir := expressReady620(t)
			var calls, fallback, marks atomic.Int32
			e.nativeApplyFn = func(string, bool, uint32, int) error { calls.Add(1); return c.tcErr }
			e.mangleApplyFn = func(six bool, _ string) error {
				marks.Add(1)
				if six && c.badMark {
					return errors.New("ipv6 unavailable")
				}
				return nil
			}
			e.fallbackCmdFn = func(string, string, ...string) (int, string) { fallback.Add(1); return c.rc, c.out }
			start := time.Now()
			snap := e.Step(start, expressSignal620())
			if snap["dataplane_status"] != "pending_sync" {
				t.Errorf("请求已下发却未标记待同步 %v", snap["dataplane_status"])
			}
			e.WaitDataplaneIdle()
			result := e.summary()
			if result["dataplane_status"] != c.status || c.mode != "" && result["dataplane_mode"] != c.mode {
				t.Errorf("真实执行结果缺失 %+v", result)
			}
			if c.badMark && calls.Load() > 0 || c.tcErr == errExpressDownOnly && fallback.Load() != 0 {
				t.Error("失败后仍继续执行或重复下发")
			}
			var state VectorExpressDataplaneSpec
			data, _ := os.ReadFile(filepath.Join(dir, "run", "vector_express_state.json"))
			_ = json.Unmarshal(data, &state)
			if state.Active != (c.status != "failed") {
				t.Errorf("磁盘意图错误 active=%t", state.Active)
			}
			m, n := marks.Load(), calls.Load()
			e.Step(start.Add(150*time.Millisecond), expressSignal620())
			e.WaitDataplaneIdle()
			if marks.Load() != m || calls.Load() != n {
				t.Error("短时间内重放同一操作")
			}
			e.Step(start.Add(2*time.Minute), expressSignal620())
			e.WaitDataplaneIdle()
			if calls.Load() == n && marks.Load() == m {
				t.Error("没有校验漂移或重试")
			}
		})
	}
}
func TestExpress620RejectObsoleteJobAndState(t *testing.T) {
	e, mux, dir := expressReady620(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	var runs atomic.Int32
	e.nativeApplyFn = func(_ string, active bool, _ uint32, _ int) error {
		if runs.Add(1) == 1 {
			close(entered)
			<-release
			return errors.New("late failure")
		}
		if active {
			t.Error("旧任务越过了关闭请求")
		}
		return nil
	}
	e.Step(time.Now(), expressSignal620())
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("未收到首次写入")
	}
	w := doV6JSONReq(t, mux, "POST", "/api/v6/express", `{"enabled":false}`)
	close(release)
	e.WaitDataplaneIdle()
	got := e.summary()
	if w.Code != 200 || got["active"] != false || got["dataplane_status"] != "verified" || got["dataplane_mode"] != "off" || runs.Load() != 2 {
		t.Fatalf("旧任务覆盖后一次写入 %d %v calls=%d", w.Code, got, runs.Load())
	}
	p := filepath.Join(dir, "run", "vector_express_state.json")
	if err := os.WriteFile(p, []byte(`{"active":true,"bg_pool_ceil_pct":85}`), 0600); err != nil {
		t.Fatal(err)
	}
	if active, _, _, _ := resolveActiveVectorExpressParamsFull(e.srv, dir); active {
		t.Fatal("禁用后重放了旧的磁盘护航状态")
	}
}

func TestExpress620ConfigCorruptionAndReadback(t *testing.T) {
	e, mux, dir := expressReady620(t)
	path := filepath.Join(dir, "data", "vector_express.json")
	for _, bad := range []string{`{"enabled":true,"enabled":false}`, `{"bg_ceil_pct":0}`, `{"forced_macs":["???"]}`, `null`, `{"enabled":`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		e.ReloadFromDisk()
		w := doV6JSONReq(t, mux, "POST", "/api/v6/express", `{"bg_ceil_pct":80}`)
		file, _ := os.ReadFile(path)
		if w.Code != 503 || string(file) != bad || e.summary()["dataplane_status"] != "failed" || e.summary()["enabled"] != false {
			t.Errorf("保留损坏配置并拒绝覆盖 %d %q %+v", w.Code, file, e.summary())
		}
	}
	if err := os.WriteFile(path, []byte(`{"enabled":true,"forced_macs":null}`), 0600); err != nil {
		t.Fatal(err)
	}
	e.ReloadFromDisk()
	w := doV6JSONReq(t, mux, "POST", "/api/v6/express", `{"expected_forced_macs":[],"forced_macs":[]}`)
	if w.Code != 200 || e.summary()["enabled"] != true {
		t.Fatalf("不兼容旧空名单 %d %s", w.Code, w.Body.String())
	}
	e.WaitDataplaneIdle()
}
