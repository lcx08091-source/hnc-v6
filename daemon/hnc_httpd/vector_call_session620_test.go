//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const expressVoiceMAC620 = "06:43:51:8b:02:33"

func expressVoiceLine620(bytes int) string {
	return fmt.Sprintf("ipv4 2 udp 17 100 src=192.168.43.12 dst=203.0.113.88 sport=5000 dport=8000 packets=12 bytes=%d src=203.0.113.88 dst=10.0.0.1 sport=8000 dport=5000 packets=11 bytes=%d mark=0 use=1\n", bytes, bytes)
}

func expressVoiceWorld620(t *testing.T) (*vectorExpressEngine, string, func(string, int64)) {
	t.Helper()
	dir := fptDir(t)
	t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "ct"))
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "acct"))
	resetConnState()
	t.Cleanup(resetConnState)
	set := holdDPISession620(t, dir)
	now := time.Now()
	set("ready", now.Add(-time.Minute).UnixNano())
	writeFile(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"192.168.43.12","online":true,"last_seen":%d}}`, expressVoiceMAC620, now.Unix()))
	s := newServer(dir)
	e := newVectorExpressEngine(s)
	// 只检查采样、状态与下发意图，禁止进入真实 TC 及防火墙执行器。
	e.dpEnabledFn = func(string) bool { return false }
	t.Cleanup(e.WaitDataplaneIdle)
	return e, dir, set
}

// 用两轮私有连接表和真实差分建立候选，只将开始时间往回拨到确认边界。
func expressVoiceWarm620(t *testing.T, e *vectorExpressEngine, dir string) {
	t.Helper()
	writeFile(t, filepath.Join(dir, "ct"), expressVoiceLine620(100))
	_ = e.srv.liveAppsByMAC()
	ageConnState(2 * time.Second)
	writeFile(t, filepath.Join(dir, "ct"), expressVoiceLine620(15000))
	_ = e.srv.liveAppsByMAC()
	liveAppState.mu.Lock()
	c := liveAppState.calls[expressVoiceMAC620]
	if c != nil {
		c.since = c.last.Add(-8 * time.Second)
	}
	liveAppState.mu.Unlock()
	if c == nil || liveCallsByMAC()[expressVoiceMAC620] == nil {
		t.Fatal("未建立双向通话候选")
	}
}

func expressVoiceActive620(all []VectorExpressDeviceSignal) bool {
	for _, s := range all {
		if s.MAC == expressVoiceMAC620 && s.HasLiveCall {
			return true
		}
	}
	return false
}

func TestExpressCallLostEvidence620(t *testing.T) {
	for _, fault := range []string{"partial", "unreadable", "no-accounting", "reset", "restart", "stale", "offline", "reassigned"} {
		t.Run(fault, func(t *testing.T) {
			e, dir, set := expressVoiceWorld620(t)
			expressVoiceWarm620(t, e, dir)
			now := time.Now()
			before := e.collectLiveSignals(now)
			if !expressVoiceActive620(before) || e.Step(now, before)["state"] != expressStateActive {
				t.Fatalf("有效同代通话未进入护航：%v", before)
			}
			switch fault {
			case "partial":
				ageConnState(2 * time.Second)
				writeFile(t, filepath.Join(dir, "ct"), expressVoiceLine620(30000)+strings.Repeat("x", (1<<20)+1))
				if sn := conntrackSnapshot(); !sn.partial || !sn.readable {
					t.Fatal("未复现有有效前缀的截断快照")
				}
			case "unreadable":
				ageConnState(2 * time.Second)
				if err := os.Remove(filepath.Join(dir, "ct")); err != nil {
					t.Fatal(err)
				}
			case "no-accounting":
				ageConnState(2 * time.Second)
				writeFile(t, filepath.Join(dir, "ct"), strings.ReplaceAll(expressVoiceLine620(30000), " bytes=30000", ""))
			case "reset":
				set("reset", now.UnixNano())
			case "restart":
				set("ready", now.UnixNano())
			case "offline":
				writeFile(t, filepath.Join(dir, "data/devices.json"), "{}")
			case "reassigned":
				writeFile(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"192.168.43.98","online":true,"last_seen":%d},"06:43:51:8b:02:34":{"ip":"192.168.43.12","online":true,"last_seen":%d}}`, expressVoiceMAC620, now.Unix(), now.Unix()))
			}
			// 不再访问设备页面。保留既有冷却策略，但旧证据绝不能延长冷却。
			at := now.Add(100 * time.Millisecond)
			if fault == "stale" {
				at = now.Add(ctBackgroundTTL + time.Second)
			}
			sig := e.collectLiveSignals(at)
			got := e.Step(at, sig)
			if expressVoiceActive620(sig) || got["state"] != expressStateCooldown {
				t.Errorf("旧通话延长护航：signals=%+v state=%v", sig, got["state"])
			}
			at = now.Add(expressDefaultHoldAfterEndSec*time.Second + time.Second)
			got = e.Step(at, e.collectLiveSignals(at))
			if got["state"] != expressStateIdle || got["bg_ceil_pct"] != 100 || e.isActive() {
				t.Errorf("原冷却到期仍压制后台：state=%v bg=%v", got["state"], got["bg_ceil_pct"])
			}
		})
	}
}

// 推进同一轮 CT 基线和对应的通话观测，保持连续的差分起点。
func expressVoiceAdvance620(d time.Duration) {
	ageConnState(d)
	liveAppState.mu.Lock()
	defer liveAppState.mu.Unlock()
	if !liveAppState.callsAt.IsZero() {
		liveAppState.callsAt = liveAppState.callsAt.Add(-d)
	}
	if !liveAppState.snapAt.IsZero() {
		liveAppState.snapAt = liveAppState.snapAt.Add(-d)
	}
	for _, c := range liveAppState.calls {
		c.since, c.last = c.since.Add(-d), c.last.Add(-d)
	}
}

func TestExpressCallWithoutPage620(t *testing.T) {
	e, dir, _ := expressVoiceWorld620(t)
	sample := func(delta time.Duration, bytes int) bool {
		t.Helper()
		if delta > 0 {
			expressVoiceAdvance620(delta)
		}
		writeFile(t, filepath.Join(dir, "ct"), expressVoiceLine620(bytes))
		return expressVoiceActive620(e.collectLiveSignals(time.Now()))
	}
	if sample(0, 100) || sample(2*time.Second, 15_000) {
		t.Fatal("单次差分不应直接进入护航")
	}
	if !sample(8*time.Second, 75_000) {
		t.Fatal("无人访问设备页时同代持续通话未生效")
	}
	if needLiveCallScan(dir, dpiSession(dir), conntrackSnapshot()) {
		t.Fatal("同一轮快照重复构造 UDP 速率键")
	}

	writeFile(t, filepath.Join(dir, "run/ip_app_map.json"), fmt.Sprintf(`{"entries":[{"ip":"203.0.113.88","app_id":"meeting","name":"云会议","category":"meeting","client":"%s"}]}`, expressVoiceMAC620))
	apps, calls := e.srv.liveAppsAndCallsByMAC()
	if calls[expressVoiceMAC620]["label"] != "云会议 · 语音通话" || len(apps[expressVoiceMAC620]) != 1 {
		t.Fatalf("护航先观测后设备页的应用或标签不可用：%v %v", apps, calls)
	}
	if !sample(4*time.Second, 75_000) || sample(4*time.Second, 75_000) {
		t.Fatal("通话结束后未遵循原 6 秒空档")
	}
	if sample(8*time.Second, 135_000) || !sample(8*time.Second, 195_000) {
		t.Fatal("重新通话时应重新计时并能恢复护航")
	}
	// 后台长时间停顿，尽管平均速率仍像通话，也不能沿用旧计时。
	if sample(30*time.Second, 420_000) {
		t.Fatal("过长的累计差分被当成连续通话")
	}
}

func TestExpressCallTimeline620(t *testing.T) {
	_, dir, _ := expressVoiceWorld620(t)
	session := dpiSession(dir)
	start := time.Now().Add(-35 * time.Second)
	c := liveCall{src: "192.168.43.12", label: "语音通话", bps: 50_000}
	owners := map[string]string{c.src: expressVoiceMAC620}
	observe := func(prev, sec int, age time.Duration, active bool) bool {
		t.Helper()
		sn := &ctSnapshot{readable: true, acct: true, at: start.Add(time.Duration(sec) * time.Second), deltaStart: start.Add(time.Duration(prev) * time.Second)}
		candidates := map[string]liveCall{}
		if active {
			candidates[expressVoiceMAC620] = c
		}
		liveAppState.mu.Lock()
		defer liveAppState.mu.Unlock()
		if !bindLiveSnapshotLocked(dir, session, sn) {
			return false
		}
		calls := observeLiveCallsLocked(sn, sn.at.Add(age), owners, candidates, false)
		return calls[expressVoiceMAC620] != nil
	}
	if observe(-8, 0, 0, true) || observe(-8, 0, time.Second, true) {
		t.Fatal("重复读取不应累计时长")
	}
	c.src = "2001:db8::12"
	owners[c.src] = expressVoiceMAC620
	if !observe(0, 8, 0, true) {
		t.Fatal("双栈地址均属同设备时应正常累计 8 秒差分")
	}
	if observe(-8, 0, 0, false) || !observe(0, 8, 0, true) {
		t.Fatal("慢读取覆盖了新观测")
	}
	if !observe(8, 12, 0, false) || !observe(8, 12, 2*time.Second, false) || observe(8, 12, 2*time.Second+1, false) {
		t.Fatal("同一份缓存中的空档应在上次出现 6 秒后到期")
	}
	if observe(12, 16, 0, true) || !observe(16, 24, 0, true) || observe(28, 32, 0, true) {
		t.Fatal("失效后或中间跳过一轮时必须重新累计")
	}
}

func TestExpressCallConcurrent620(t *testing.T) {
	e, dir, _ := expressVoiceWorld620(t)
	expressVoiceWarm620(t, e, dir)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 4; n++ {
				_, calls := e.srv.liveAppsAndCallsByMAC()
				if calls[expressVoiceMAC620] == nil || !expressVoiceActive620(e.collectLiveSignals(time.Now())) {
					t.Errorf("并发读取丢失同代有效的通话")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestExpressCallLostLock620(t *testing.T) {
	e, dir, _ := expressVoiceWorld620(t)
	expressVoiceWarm620(t, e, dir)
	lock := filepath.Join(dir, "run/dpid.lock")
	content, err := os.ReadFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	writeFile(t, lock, string(content))
	if dpiSession(dir) != "" || len(liveCallsByMAC()) != 0 {
		t.Fatal("无主的 ready 文件不应维持旧页面通话")
	}
	if expressVoiceActive620(e.collectLiveSignals(time.Now())) {
		t.Fatal("无主的 ready 文件不应激活护航")
	}
}
