package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// 仅替换执行器，跨实例保留模拟队列和真实的私有回执文件。
func TestExpressLifecycle620ColdDecision(t *testing.T) {
	old, _, dir := expressReady620(t)
	var queue atomic.Bool
	var releases atomic.Int32
	old.nativeApplyFn = func(_ string, active bool, _ uint32, _ int) error {
		queue.Store(active)
		if !active {
			releases.Add(1)
		}
		return nil
	}
	old.Step(time.Now(), expressSignal620())
	old.WaitDataplaneIdle()
	if !queue.Load() || old.summary()["dataplane_status"] != "verified" {
		t.Fatal("未能建立旧实例的有效护航")
	}

	s := newServer(dir)
	e := s.v6State().express
	e.nativeApplyFn, e.mangleApplyFn, e.fallbackCmdFn = old.nativeApplyFn, old.mangleApplyFn, old.fallbackCmdFn
	e.invalidateFn = func(string, string) {}
	t.Cleanup(e.WaitDataplaneIdle)
	// 保留已有恢复契约。尚无首轮决策时，允许兼容重放近期的有效回执。
	if active, _, _, _ := resolveActiveVectorExpressParamsFull(s, dir); !active {
		t.Fatal("首轮前的有效回执失去兼容性")
	}
	e.Step(time.Now(), nil)
	e.WaitDataplaneIdle()
	replay, _, _, _ := resolveActiveVectorExpressParamsFull(s, dir)
	snap := e.summary()
	if snap["state"] != expressStateIdle || replay || queue.Load() || releases.Load() != 1 ||
		snap["dataplane_status"] != "verified" || snap["dataplane_mode"] != "off" {
		t.Fatalf("首轮无信号后应归还旧队列且不再允许激活重放，状态=%v 重放=%v 队列=%v 归还次数=%d", snap, replay, queue.Load(), releases.Load())
	}
}

// 关热点后只注入活动变更，验证已有退避到期后能恢复，并保留成功后幂等停表的语义。
func TestExpressLifecycle620OffFailure(t *testing.T) {
	e, _, dir := expressReady620(t)
	var queue atomic.Bool
	var attempts atomic.Int32
	e.invalidateFn = func(string, string) {}
	e.nativeApplyFn = func(_ string, active bool, _ uint32, _ int) error {
		if !active && attempts.Add(1) == 1 {
			return errExpressUnverified
		}
		queue.Store(active)
		return nil
	}
	e.Step(time.Now(), expressSignal620())
	e.WaitDataplaneIdle()
	if !queue.Load() {
		t.Fatal("未建立护航队列")
	}
	writeFile(t, filepath.Join(dir, "run/hnc_state"), "INACTIVE\n")
	events := make(chan struct{})
	e.activityHook = func() (<-chan struct{}, Activity) { return events, Activity{Known: true} }
	e.simActiveHook = func() bool { return false }
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); e.runLoop(stop) }()
	defer func() { close(stop); <-done; e.WaitDataplaneIdle() }()
	// 无缓冲发送成功时，上一轮已走完并回到事件等待处。
	event := func() {
		t.Helper()
		select {
		case events <- struct{}{}:
			e.WaitDataplaneIdle()
		case <-time.After(2 * time.Second):
			t.Fatal("关热点后未回到事件等待")
		}
	}
	event()
	event()
	if got := e.summary(); attempts.Load() != 1 || !queue.Load() || got["dataplane_status"] != "partial" {
		t.Fatalf("归还未确认时不应报成功或立即重试，状态=%v 尝试=%d", got, attempts.Load())
	}
	e.mu.Lock()
	armed := !e.dpCheckAfter.IsZero()
	e.dpCheckAfter = time.Now().Add(-time.Second)
	e.mu.Unlock()
	if !armed {
		t.Fatal("未保留归还失败后的退避")
	}
	event()
	event()
	event()
	if got := e.summary(); attempts.Load() != 2 || queue.Load() || got["dataplane_status"] != "verified" || got["dataplane_mode"] != "off" {
		t.Fatalf("退避到期后再收活动事件应补齐归还，成功后不重复，状态=%v 队列=%v 尝试=%d", got, queue.Load(), attempts.Load())
	}
}

// 只替换内核写入。真实等待退避，期间不制造活动事件。
func TestExpressLifecycle620AutonomousRetry(t *testing.T) {
	e, _, dir := expressReady620(t)
	var attempts atomic.Int32
	e.invalidateFn = func(string, string) {}
	failed, recovered := make(chan time.Time, 1), make(chan time.Time, 1)
	e.nativeApplyFn = func(_ string, active bool, _ uint32, _ int) error {
		if active {
			return errExpressDownOnly
		}
		switch attempts.Add(1) {
		case 1:
			failed <- time.Now()
			return errExpressUnverified
		case 2:
			recovered <- time.Now()
		}
		return nil
	}
	// 长期仅下行的重检次数不应耗尽关热点时首次归还的退避额度。
	for i := range 5 {
		e.Step(time.Now().Add(time.Duration(i)*2*time.Minute), expressSignal620())
		e.WaitDataplaneIdle()
	}
	if e.summary()["dataplane_mode"] != "down_only" {
		t.Fatal("未建立降级护航状态")
	}
	writeFile(t, filepath.Join(dir, "run/hnc_state"), "INACTIVE\n")
	e.activityHook = func() (<-chan struct{}, Activity) { return nil, Activity{Known: true} }
	e.simActiveHook = func() bool { return false }
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); e.runLoop(stop) }()
	defer func() { close(stop); <-done; e.WaitDataplaneIdle() }()
	select {
	case end := <-recovered:
		elapsed := end.Sub(<-failed)
		if elapsed < 5*time.Second {
			t.Fatalf("提前撤销 %s", elapsed)
		}
		t.Logf("关热点归还实际退避 %s", elapsed)
	case <-time.After(9 * time.Second):
		t.Fatal("没有活动变化时归还失败未补偿")
	}
	waitEngineCond(t, 2*time.Second, "补偿后停表", func() bool {
		return e.LoopMode() == v6EngineModeSleeping && e.summary()["dataplane_status"] == "verified"
	})
	if _, armed := e.releaseRetry(); armed || attempts.Load() != 2 {
		t.Fatal("补偿后仍安排重试", attempts.Load())
	}
}

func TestExpressLifecycle620Shutdown(t *testing.T) {
	e, _, _ := expressReady620(t)
	entered, release := make(chan struct{}), make(chan struct{})
	e.nativeApplyFn = func(_ string, active bool, _ uint32, _ int) error {
		close(entered)
		<-release
		return nil
	}
	e.Step(time.Now(), expressSignal620())
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("未进入护航写入")
	}
	done := make(chan struct{})
	go func() { e.srv.waitV6FeatureLoops(); close(done) }()
	select {
	case <-done:
		close(release)
		t.Fatal("退出早于内核写入")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("退出未收敛")
	}
	if snap := e.summary(); snap["dataplane_status"] != "verified" || snap["active"] != true {
		t.Fatal("服务退出不应擅自撤销现有策略", snap)
	}
}

func TestExpressLifecycle620NoClientRetry(t *testing.T) {
	e, _, _ := expressReady620(t)
	e.holdDurOverride = 60 * time.Millisecond
	e.activityHook = func() (<-chan struct{}, Activity) {
		return nil, Activity{Known: true, HotspotActive: true, HotspotIface: "wlan2"}
	}
	e.simActiveHook = func() bool { return false }
	var attempts atomic.Int32
	e.nativeApplyFn = func(_ string, active bool, _ uint32, _ int) error {
		if !active && attempts.Add(1) == 1 {
			return errExpressUnverified
		}
		return nil
	}
	e.Step(time.Now(), expressSignal620())
	e.WaitDataplaneIdle()
	if !e.isActive() {
		t.Fatal("初始状态未建立")
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); e.runLoop(stop) }()
	defer func() { close(stop); <-done; e.WaitDataplaneIdle() }()
	start := time.Now()
	waitEngineCond(t, 9*time.Second, "无客户端异步归还失败后补偿", func() bool {
		return attempts.Load() == 2 && e.LoopMode() == v6EngineModeSleeping &&
			e.summary()["dataplane_status"] == "verified" && !e.isActive()
	})
	if time.Since(start) < 5*time.Second {
		t.Fatal("提前重试")
	}
}

func TestExpressLifecycle620ColdRecheck(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		release    bool
	}{
		{"stale", `{"active":true,"bg_pool_ceil_pct":85,"updated_at":1}`, true},
		{"alreadyOff", `{"active":false,"bg_pool_ceil_pct":100}`, false},
		{"invalid", `{"active":true,"bg_pool_ceil_pct":85`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, dir := expressReady620(t)
			writeFile(t, filepath.Join(dir, "run/vector_express_state.json"), tc.data)
			e := newServer(dir).v6State().express
			e.mangleApplyFn = func(bool, string) error { return nil }
			var total, activations atomic.Int32
			e.nativeApplyFn = func(_ string, active bool, _ uint32, _ int) error {
				total.Add(1)
				if active {
					activations.Add(1)
				}
				return nil
			}
			if _, pct := savedExpressState(dir); pct != 0 {
				t.Fatal("过期或非法记录不能用于重放")
			}
			e.summary()
			if total.Load() != 0 {
				t.Fatal("只读时写队列")
			}
			for range 2 {
				e.Step(time.Now(), nil)
				e.WaitDataplaneIdle()
			}
			if activations.Load() != 0 || tc.release && total.Load() != 1 || !tc.release && total.Load() != 0 {
				t.Fatal(total.Load(), activations.Load())
			}
		})
	}
}

// 首次归还中断时，近期的旧激活记录不应在服务重启后继续授权重放。
func TestExpressLifecycle620RestartDuringRelease(t *testing.T) {
	e, _, dir := expressReady620(t)
	e.Step(time.Now(), expressSignal620())
	e.WaitDataplaneIdle()
	if !e.isActive() || e.summary()["dataplane_status"] != "verified" {
		t.Fatal("旧护航未生效")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	e.nativeApplyFn = func(_ string, active bool, _ uint32, _ int) error {
		close(entered)
		<-release
		return errExpressUnverified
	}
	e.invalidateFn = func(string, string) {}
	done := make(chan struct{})
	go func() { defer close(done); e.resetForHotspotOff(time.Now()) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("未发起归还")
	}
	pending := func(want bool) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "run", "vector_express_state.json"))
		var record struct {
			Active         bool `json:"active"`
			CleanupPending bool `json:"cleanup_pending"`
		}
		if err != nil || json.Unmarshal(data, &record) != nil || record.Active || record.CleanupPending != want {
			t.Errorf("持久状态不符 want pending=%v got=%s err=%v", want, data, err)
		}
	}
	pending(true)
	close(release)
	<-done
	pending(true)
	s := newServer(dir)
	next := s.v6State().express
	next.mangleApplyFn = e.mangleApplyFn
	var calls, enabled atomic.Int32
	next.nativeApplyFn = func(_ string, active bool, _ uint32, _ int) error {
		calls.Add(1)
		if active {
			enabled.Add(1)
		}
		return nil
	}
	for range 2 {
		next.Step(time.Now(), nil)
		next.WaitDataplaneIdle()
	}
	if calls.Load() != 1 || enabled.Load() != 0 || next.summary()["dataplane_mode"] != "off" {
		t.Errorf("重启未按待办归还，调用 %d 启用 %d 状态 %v", calls.Load(), enabled.Load(), next.summary())
	}
	pending(false)
}

func TestExpressLifecycle620ForceRequiresFreshDevice(t *testing.T) {
	const mac = "02:aa:bb:cc:dd:04"
	const live = `{"02:aa:bb:cc:dd:04":{"online":true,"ip":"192.0.2.4"}}`
	for _, tc := range []struct {
		name, data string
		active     bool
	}{
		{"live", live, true},
		{"expired", live, false},
		{"edge", live, true},
		{"outside", live, false},
		{"ahead", live, false},
		{"clockSkew", live, true},
		{"staleRow", `{"02:aa:bb:cc:dd:04":{"online":true,"ip":"192.0.2.4","last_seen":1}}`, false},
		{"ambiguous", `{"02:aa:bb:cc:dd:04":{"online":true,"ip":"192.0.2.4"},"02:aa:bb:cc:dd:05":{"online":true,"ip":"192.0.2.4"}}`, false},
		{"wrongMAC", `{"02:aa:bb:cc:dd:04":{"online":true,"ip":"192.0.2.4","mac":"02:aa:bb:cc:dd:05"}}`, false},
		{"simDisabled", `{"02:aa:bb:cc:dd:04":{"online":true,"ip":"192.0.2.4","sim":true}}`, false},
		{"ipv6", `{"02:aa:bb:cc:dd:04":{"online":true,"ip":"2001:db8::4"}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _, dir := expressReady620(t)
			e.cfg.ForcedMACs = []string{mac}
			e.cfg.AutoDetect = false
			path := filepath.Join(dir, "data", "devices.json")
			writeFile(t, path, tc.data)
			now := time.Now()
			if age, ok := map[string]int{"expired": 300, "edge": 90, "outside": 91, "ahead": -6, "clockSkew": -5}[tc.name]; ok {
				old := now.Add(-time.Duration(age) * time.Second)
				if err := os.Chtimes(path, old, old); err != nil {
					t.Fatal(err)
				}
			}
			r := e.Step(now, nil)
			e.WaitDataplaneIdle()
			if e.isActive() != tc.active || r["active"] != tc.active {
				t.Fatalf("手动护航匹配错误 预期 %v 实际 %v", tc.active, e.summary())
			}
		})
	}
}
