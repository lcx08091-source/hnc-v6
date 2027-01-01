package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// 真实温控控制器和根带宽仲裁器，只替换传感器、活动度和内核队列。
func thermoControlFixture(t *testing.T) (*server, *thermoCruiseEngine, *hnc07Kernel) {
	t.Helper()
	s, k := shaperFixture(t, true)
	t.Cleanup(func() { v6Registry.Delete(s) })
	s.jsonCache = newJSONFileCache()
	s.writeCounter = NewWriteCounter()
	if r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "20mbit", "rate_up": "10mbit"}); !r.OK {
		t.Fatal(r)
	}
	e := s.v6State().thermo
	e.activityHook = func() (<-chan struct{}, Activity) {
		return nil, Activity{Known: true, HotspotActive: true, WebUIActive: true}
	}
	e.batteryReadHook = func() ThermoBatteryReading { return thermoControlReading(49) }
	return s, e, k
}

func thermoControlReading(c float64) ThermoBatteryReading {
	return ThermoBatteryReading{Available: true, TempC: c, BatteryTempC: c, CapacityPct: 70, Status: "Discharging"}
}

func thermoControlHTTP(t *testing.T, s *server, payload string) (int, map[string]any) {
	t.Helper()
	method := http.MethodGet
	if payload != "" {
		method = http.MethodPost
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(method, "/api/v6/thermo", strings.NewReader(payload))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-HNC-CSRF", "1")
	s.apiThermoCruise(w, r)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return w.Code, body
}

func thermoControlRates(t *testing.T, k *hnc07Kernel, down, up int) {
	t.Helper()
	d, u := k.rate(hnc07Down, 1), k.rate(hnc07Up, 1)
	if d != kbpsToBytesPerSec(down) || u != kbpsToBytesPerSec(up) {
		t.Fatalf("根类实测 %d/%d kbps，期望 %d/%d", d/125, u/125, down, up)
	}
}

func thermoControlRun(t *testing.T, e *thermoCruiseEngine) map[string]any {
	t.Helper()
	b, err := os.ReadFile(e.stateRunPath())
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestThermoControlReleaseFailure(t *testing.T) {
	for _, mode := range []string{"disabled", "stage2_off", "sensor", "express", "cool", "ignored"} {
		t.Run(mode, func(t *testing.T) {
			s, e, k := thermoControlFixture(t)
			epoch := time.Now()
			at := func(sec int) time.Time { return epoch.Add(time.Duration(sec) * time.Second) }
			e.Evaluate(epoch, thermoControlReading(49), false)
			thermoControlRates(t, k, 12000, 6000)
			a := s.shaperArbiter()
			apply, blocked := a.applyHook, true
			a.applyHook = func(iface string, on bool, d, u int, prev bool) error {
				if d == 20000 && blocked {
					blocked = false
					if mode == "ignored" {
						return nil
					}
					return errors.New("模拟根类暂时拒写")
				}
				return apply(iface, on, d, u, prev)
			}
			var snap map[string]any
			rd := thermoControlReading(49)
			switch mode {
			case "sensor":
				rd = ThermoBatteryReading{}
				snap = e.Evaluate(at(1), rd, false)
			case "express":
				snap = e.Evaluate(at(1), rd, true)
			case "cool":
				rd = thermoControlReading(37)
				for _, sec := range []int{1, 61, 71, 81} {
					snap = e.Evaluate(at(sec), rd, false)
				}
				thermoControlRates(t, k, 17280, 8640)
			default:
				body := `{"enabled":false}`
				if mode == "stage2_off" {
					body = `{"stage2_shaper_enabled":false}`
				}
				var code int
				code, snap = thermoControlHTTP(t, s, body)
				if code != http.StatusServiceUnavailable || snap["config_saved"] != true || snap["status"] != "partial" {
					t.Errorf("必须区分配置已保存和队列未恢复，HTTP %d，回执 %v", code, snap)
				}
			}
			if blocked || snap["ok"] != false || snap["thermo_release_pending"] != true || thermoControlRun(t, e)["thermo_release_pending"] != true {
				t.Errorf("解除失败被当作完成，回执 %v", snap)
			}
			if code, read := thermoControlHTTP(t, s, ""); code != 200 || read["thermo_release_pending"] != true || read["status"] != "partial" {
				t.Fatalf("读面漏报待解除状态 HTTP %d，回执 %v", code, read)
			}
			if mode != "cool" {
				thermoControlRates(t, k, 12000, 6000)
			}
			if mode == "disabled" {
				s.retryDeferredRoot(at(91))
			} else {
				e.Evaluate(at(91), rd, mode == "express")
			}
			thermoControlRates(t, k, 20000, 10000)
			before := k.writeCount()
			e.Evaluate(at(101), rd, mode == "express")
			s.retryDeferredRoot(at(161))
			if k.writeCount() != before || thermoControlRun(t, e)["thermo_release_pending"] != false {
				t.Fatal("恢复完成仍在重试")
			}
		})
	}
}

func TestThermoControlPendingScope(t *testing.T) {
	for _, mode := range []string{"hot", "iface", "ifindex", "ifb_index", "transient_index", "new_static"} {
		t.Run(mode, func(t *testing.T) {
			s, e, k := thermoControlFixture(t)
			now := time.Now()
			e.Evaluate(now, thermoControlReading(49), false)
			a := s.shaperArbiter()
			apply := a.applyHook
			a.applyHook = func(string, bool, int, int, bool) error { return errors.New("暂时拒写") }
			e.Evaluate(now.Add(time.Second), ThermoBatteryReading{}, false)
			writes := 0
			a.applyHook = func(i string, on bool, d, u int, prev bool) error {
				writes++
				if mode == "hot" && d != 12000 {
					t.Errorf("新升温被旧解除覆盖 %d/%d", d, u)
				}
				return apply(i, on, d, u, prev)
			}
			rd := ThermoBatteryReading{}
			switch mode {
			case "hot":
				rd = thermoControlReading(49)
			case "iface":
				writeFileT(t, filepath.Join(s.hncDir, "run", "hnc_state"), "ACTIVE:wlan3\n")
			case "ifindex":
				k.idx[hnc07Iface] = hnc07NewIdx
			case "ifb_index":
				k.idx["ifb0"] = hnc07NewIdx
			case "transient_index":
				k.resolveErr[hnc07Iface] = errors.New("接口索引暂不可读")
				waiting := e.Evaluate(now.Add(5*time.Second), rd, false)
				if waiting["thermo_release_pending"] != true || writes != 0 {
					t.Error("接口代次尚不确定时应停止写入、保留待解除状态")
				}
				delete(k.resolveErr, hnc07Iface)
			case "new_static":
				hnc07WriteRules(t, s.hncDir, true, "18mbit", "9mbit")
				s.jsonCache.Invalidate(filepath.Join(s.hncDir, "data", "rules.json"))
				rulesStore.Invalidate(s.hncDir)
			}
			if mode == "iface" || mode == "ifindex" || mode == "ifb_index" {
				s.retryDeferredRoot(now.Add(5 * time.Second))
			}
			e.Evaluate(now.Add(10*time.Second), rd, false)
			s.retryDeferredRoot(now.Add(time.Minute))
			if mode == "transient_index" {
				thermoControlRates(t, k, 20000, 10000)
			} else if mode == "new_static" {
				thermoControlRates(t, k, 18000, 9000)
			} else {
				thermoControlRates(t, k, 12000, 6000)
				if mode != "hot" && writes != 0 {
					t.Fatalf("换口仍执行旧解除 %d 次", writes)
				}
			}
		})
	}
}

func TestThermoControlCleanupWindow(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(strconv.FormatBool(restart), func(t *testing.T) {
			s, e, k := thermoControlFixture(t)
			now := time.Now()
			hot := thermoControlReading(49)
			e.Evaluate(now.Add(-time.Second), hot, false)
			thermoControlRates(t, k, 12000, 6000)
			writeFileT(t, filepath.Join(s.hncDir, "run", "cleanup_rules.marker"), strconv.FormatInt(now.Unix(), 10))
			k.put(hnc07Down, 1, DefaultHTBRootRateBps)
			k.put(hnc07Up, 1, DefaultHTBRootRateBps)
			if restart {
				rootShaperArbiterRegistry.Delete(s)
				v6Registry.Delete(s)
				hnc07HookArbiter(s.shaperArbiter(), k, nil)
				fresh := s.v6State().thermo
				fresh.activityHook = e.activityHook
				e = fresh
			}
			n := k.writeCount()
			snap := e.Evaluate(now.Add(599*time.Second), hot, false)
			if n != k.writeCount() || snap["stage2_shaper_active"] != false || snap["thermo_suppressed"] != true || s.shaperArbiter().Snapshot().ThermoStage2Active {
				t.Errorf("撤销期间仍下发温控或报告生效 %v", snap)
			}
			e.Evaluate(now.Add(600*time.Second), hot, false)
			thermoControlRates(t, k, 12000, 6000)
		})
	}
}

func TestThermoControlReadOnlyAndRecovery(t *testing.T) {
	s, e, k := thermoControlFixture(t)
	code, body := thermoControlHTTP(t, s, "")
	if code != 200 || body["temp_c"] != float64(49) || body["effective_stage"] != float64(0) {
		t.Errorf("看板应展示温度与当前阶段 %v", body)
	}
	if _, err := os.Stat(e.stateRunPath()); !os.IsNotExist(err) {
		t.Error("首个 GET 写入运行态")
	}
	start := time.Now().Add(-90 * time.Second)
	eval := func(sec int) { e.Evaluate(start.Add(time.Duration(sec)*time.Second), thermoControlReading(37), false) }
	e.Evaluate(start, thermoControlReading(49), false)
	eval(1)
	e.batteryReadHook = func() ThermoBatteryReading { return thermoControlReading(37) }
	before := thermoControlRun(t, e)
	for i := 0; i < 3; i++ {
		_, body := thermoControlHTTP(t, s, "")
		if body["stage2_shaper_active"] != true || body["temp_c"] != float64(37) {
			t.Errorf("GET 不应代替巡检 %v", body)
		}
	}
	if thermoControlRun(t, e)["updated_at"] != before["updated_at"] {
		t.Error("看板推进了温控时钟")
	}
	thermoControlRates(t, k, 12000, 6000)
	eval(61)
	eval(61)
	eval(70)
	thermoControlRates(t, k, 14400, 7200)
	eval(71)
	thermoControlRates(t, k, 17280, 8640)
	eval(81)
	thermoControlRates(t, k, 20000, 10000)
}

func TestThermoControlRecoveryRunFile(t *testing.T) {
	_, e, k := thermoControlFixture(t)
	now := time.Now()
	e.Evaluate(now, thermoControlReading(49), false)
	for _, step := range []struct {
		sec, d, u  int
		recovering bool
	}{
		{1, 12000, 6000, false}, {61, 14400, 7200, true}, {71, 17280, 8640, true}, {81, 0, 0, false}, {91, 0, 0, false},
	} {
		e.Evaluate(now.Add(time.Duration(step.sec)*time.Second), thermoControlReading(37), false)
		got := thermoControlRun(t, e)
		if got["thermo_cap_down_mbps"] != float64(step.d)/1000 || got["thermo_cap_up_mbps"] != float64(step.u)/1000 || got["thermo_recovering"] != step.recovering {
			t.Errorf("第 %d 秒，落盘双向上限/恢复 %v/%v %v", step.sec, got["thermo_cap_down_mbps"], got["thermo_cap_up_mbps"], got["thermo_recovering"])
		}
		if step.sec == 91 && got["updated_at"] != float64(now.Unix()+81) {
			t.Error("末步未落盘或同值反复刷盘")
		}
	}
	thermoControlRates(t, k, 20000, 10000)
}

func TestThermoControlRetiredEvaluation(t *testing.T) {
	for _, body := range []string{`{"enabled":false}`, `{"stage2_shaper_enabled":false}`} {
		t.Run(body, func(t *testing.T) {
			s, e, k := thermoControlFixture(t)
			old := e.activityHook
			// 固定为旧巡检在读取活动度时暂停，显式关闭完成后才恢复。
			e.activityHook = func() (<-chan struct{}, Activity) {
				e.activityHook = old
				code, ack := thermoControlHTTP(t, s, body)
				if code != 200 || ack["ok"] != true {
					t.Fatal(ack)
				}
				thermoControlRates(t, k, 20000, 10000)
				return old()
			}
			e.Evaluate(time.Now(), thermoControlReading(49), false)
			thermoControlRates(t, k, 20000, 10000)
			if e.PeekQuickState().Stage2ShaperActive || s.shaperArbiter().Snapshot().ThermoStage2Active || thermoControlRun(t, e)["stage2_shaper_active"] != false {
				t.Fatal("过期评估覆盖了新状态")
			}
		})
	}
}

// 不改变配置数值。旧高温样本晚于新的常温巡检返回，也不能再进二阶或写坏运行态。
func TestThermoControlDelayedSample(t *testing.T) {
	s, e, k := thermoControlFixture(t)
	started, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	e.batteryReadHook = func() ThermoBatteryReading {
		if first.CompareAndSwap(false, true) {
			close(started)
			<-resume
			return thermoControlReading(49)
		}
		return thermoControlReading(37)
	}
	go func() {
		defer close(done)
		e.patrol(time.Now(), nil)
	}()
	<-started
	code, ack := thermoControlHTTP(t, s, `{"enabled":true}`)
	close(resume)
	<-done
	if code != 200 || ack["effective_stage"] != float64(0) || thermoControlRun(t, e)["temp_c"] != float64(37) || e.PeekQuickState().TempC != 37 {
		t.Fatal("新评估已完成，迟到的旧采样仍修改控制状态", ack)
	}
	thermoControlRates(t, k, 20000, 10000)
}

// 反复刷新读到坏传感器也不能清空二阶或推进故障计数，真正巡检仍要立即熔断。
func TestThermoControlReadOnlyFault(t *testing.T) {
	s, e, k := thermoControlFixture(t)
	e.Evaluate(time.Now(), thermoControlReading(49), false)
	e.batteryReadHook = func() ThermoBatteryReading { return ThermoBatteryReading{} }
	for range 3 {
		code, snap := thermoControlHTTP(t, s, "")
		if code != 200 || snap["available"] != false || snap["sensor_fault_count"] != float64(0) || snap["stage2_shaper_active"] != true {
			t.Fatal("看板读数改变了温控状态", snap)
		}
	}
	thermoControlRates(t, k, 12000, 6000)
	e.patrol(time.Now(), nil)
	thermoControlRates(t, k, 20000, 10000)
	if got := e.PeekQuickState(); got.Stage2ShaperActive || got.SensorFaultCount != 1 {
		t.Fatal(got)
	}
}

// 初次压速拒写也需显示未同步。下一次正常评估可生效，稳定后不重复下发。
func TestThermoControlEntryFailure(t *testing.T) {
	s, e, k := thermoControlFixture(t)
	a := s.shaperArbiter()
	apply := a.applyHook
	a.applyHook = func(string, bool, int, int, bool) error { return errors.New("首次拒写") }
	now := time.Now()
	first := e.Evaluate(now, thermoControlReading(49), false)
	if first["ok"] != false || first["thermo_apply_pending"] != true || first["thermo_release_pending"] != false || e.PeekQuickState().Stage2ShaperActive {
		t.Fatalf("初次压速失败未正确报告 %v", first)
	}
	thermoControlRates(t, k, 20000, 10000)
	a.applyHook = apply
	next := e.Evaluate(now.Add(10*time.Second), thermoControlReading(49), false)
	if next["ok"] != true || next["thermo_apply_pending"] != false || !e.PeekQuickState().Stage2ShaperActive {
		t.Fatal(next)
	}
	thermoControlRates(t, k, 12000, 6000)
	n := k.writeCount()
	e.Evaluate(now.Add(20*time.Second), thermoControlReading(49), false)
	if n != k.writeCount() {
		t.Fatal("重复下发同一目标")
	}
}

// 中间一步被拒后，下一次成功重试才是本步生效时间。同一时刻的唤醒不能连跳两次。
func TestThermoControlRetryClock(t *testing.T) {
	s, e, k := thermoControlFixture(t)
	a := s.shaperArbiter()
	start := time.Now()
	e.Evaluate(start, thermoControlReading(49), false)
	cool := func(sec int) map[string]any {
		return e.Evaluate(start.Add(time.Duration(sec)*time.Second), thermoControlReading(37), false)
	}
	cool(1)
	apply := a.applyHook
	a.applyHook = func(string, bool, int, int, bool) error { return errors.New("中间一步暂时拒写") }
	if first := cool(61); first["ok"] != false || first["thermo_apply_pending"] != true || first["thermo_recovering"] != true {
		t.Fatal(first)
	}
	thermoControlRates(t, k, 12000, 6000)
	a.applyHook = apply
	cool(81)
	thermoControlRates(t, k, 14400, 7200)
	cool(81)
	cool(90)
	thermoControlRates(t, k, 14400, 7200)
	cool(91)
	thermoControlRates(t, k, 17280, 8640)
}

// 临时盘不可写时不能把这次结果记成已落盘。恢复后即使读数不变也应重试。
func TestThermoControlRunWriteRetry(t *testing.T) {
	_, e, k := thermoControlFixture(t)
	start := time.Now()
	path := e.stateRunPath()
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	rd := thermoControlReading(49)
	e.Evaluate(start, rd, false)
	thermoControlRates(t, k, 12000, 6000)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	before := k.writeCount()
	e.Evaluate(start.Add(10*time.Second), rd, false)
	run := thermoControlRun(t, e)
	if run["thermo_cap_down_mbps"] != float64(12) || run["thermo_cap_up_mbps"] != float64(6) || k.writeCount() != before {
		t.Fatal("同值重试应只补写诊断快照", run)
	}
}
