package main

import (
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

// 同一份活动广播应唤醒所有引擎，配置通知只影响对应的一个。活跃中途
// 的广播和手动唤醒都不应把下次周期巡检推迟到新的整周期以后。
func TestV6EngineLoopWakeAndCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		feed := newMockActivityFeed(Activity{})
		express := newVectorExpressEngine(nil)
		leash := newUpdateLeashEngine(nil)
		thermo := newThermoCruiseEngine(nil)
		express.activityHook, leash.activityHook, thermo.activityHook = feed.Read, feed.Read, feed.Read
		var sim bool
		simOn := func() bool { return sim }
		express.simActiveHook, leash.simActiveHook, thermo.simActiveHook = simOn, simOn, simOn
		const interval = 10 * time.Second
		express.pollInterval, leash.pollInterval, thermo.pollInterval = interval, interval, interval

		var samples [3]int
		express.dpEnabledFn = func(string) bool { return false }
		express.signalHook = func(time.Time) []VectorExpressDeviceSignal {
			samples[0]++
			return nil
		}
		leash.mangleApplyFn = func(bool, string) error { return nil }
		leash.flowsHook = func() []UpdateFlowInput {
			samples[1]++
			return nil
		}
		thermo.batteryReadHook = func() ThermoBatteryReading {
			samples[2]++
			return ThermoBatteryReading{Available: true, TempC: 30, CapacityPct: 80}
		}
		check := func(step string, mode v6EngineLoopMode, want [3]int) {
			t.Helper()
			synctest.Wait()
			if express.LoopMode() != mode || leash.LoopMode() != mode || thermo.LoopMode() != mode || samples != want {
				t.Errorf("%s，护航、拴绳、温控档位 %d/%d/%d，采样 %v，期望档位 %d，采样 %v",
					step, express.LoopMode(), leash.LoopMode(), thermo.LoopMode(), samples, mode, want)
			}
		}

		stop := make(chan struct{})
		express.Wake()
		express.Wake()
		go express.runLoop(stop)
		go leash.runLoop(stop)
		go thermo.runLoop(stop)
		check("活动未知，合并启动前的重复通知", v6EngineModeActive, [3]int{2, 1, 1})
		bg := Activity{Known: true, HotspotActive: true, ScreenKnown: true, ClientsOnline: 1}
		feed.Set(bg)
		synctest.Sleep(4 * time.Second)
		leash.Wake()
		check("熄屏有客户端，单独唤醒拴绳", v6EngineModeActive, [3]int{2, 2, 1})
		feed.Set(Activity{Known: true, HotspotActive: true, WebUIActive: true})
		synctest.Sleep(6 * time.Second)
		check("仅有界面活动，原周期到达", v6EngineModeActive, [3]int{3, 3, 2})

		feed.Set(Activity{Known: true, HotspotActive: true})
		synctest.Sleep(time.Minute)
		check("零客户端，无待释放规则", v6EngineModeSleeping, [3]int{3, 3, 2})
		sim = true
		feed.Set(Activity{Known: true})
		check("热点关闭，仿真开启", v6EngineModeActive, [3]int{4, 4, 3})
		sim = false
		feed.Set(Activity{Known: true})
		synctest.Sleep(time.Minute)
		check("结束仿真", v6EngineModeSleeping, [3]int{4, 4, 3})
		feed.Set(bg)
		check("重新开启热点", v6EngineModeActive, [3]int{5, 5, 4})
		thermo.Wake()
		check("单独唤醒温控", v6EngineModeActive, [3]int{5, 5, 5})
		close(stop)
		check("停止", v6EngineModeSleeping, [3]int{5, 5, 5})
	})
}

func TestV6EngineLoopScalpelOffPreservesHostExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		feed := newMockActivityFeed(Activity{Known: true})
		e := newFlowScalpelEngine(nil)
		e.activityHook = feed.Read
		sim := true
		e.simActiveHook = func() bool { return sim }
		var hotspot, host int
		e.iptRunner = func(int, string) error {
			hotspot++
			return nil
		}
		e.hostIptRunner = func(int, string) error {
			host++
			return nil
		}
		start := time.Now()
		e.rules = []ScalpelActiveRule{{ExpiresAt: start.Add(time.Second)}}
		e.hostRules = []ScalpelActiveRule{{ExpiresAt: start.Add(5 * time.Second)}}
		stop := make(chan struct{})
		defer close(stop)
		go e.runLoop(stop)
		synctest.Wait()
		if !e.IsTickerActive() || e.HotspotActiveRuleCount() != 1 || hotspot != 0 {
			t.Fatal("仿真中不应因真实热点关闭而清除规则")
		}

		sim = false
		feed.Set(Activity{Known: true})
		synctest.Sleep(2 * time.Second)
		synctest.Wait()
		if !e.IsTickerActive() || e.HotspotActiveRuleCount() != 0 || e.HostActiveRuleCount() != 1 || hotspot != 1 || host != 0 {
			t.Fatalf("关热点后只应清除热点规则，实际清除次数 %d/%d", hotspot, host)
		}
		e.notifyRuleAdded()
		synctest.Sleep(4 * time.Second)
		synctest.Wait()
		if e.IsTickerActive() || e.ActiveRuleCount() != 0 || hotspot != 1 || host != 1 {
			t.Fatalf("本机规则应按原截止时间单次回收并停表，实际清除次数 %d/%d", hotspot, host)
		}
	})
}

// 接口快速关停并重开时，活动快照可能始终显示有客户端，因而没有任何通知。
func TestV6EngineLoopLeashRestartWithoutBroadcast(t *testing.T) {
	dir := t.TempDir()
	s := newServer(dir)
	defer simStores.Delete(dir)
	state := filepath.Join(dir, "run", "hnc_state")
	writeFileT(t, state, "ACTIVE:ap13\n")
	synctest.Test(t, func(t *testing.T) {
		e := newUpdateLeashEngine(s)
		e.pollInterval = time.Second
		e.activityHook = func() (<-chan struct{}, Activity) {
			return nil, Activity{Known: true, HotspotActive: true, ClientsOnline: 1}
		}
		var samples int
		e.flowsHook = func() []UpdateFlowInput {
			samples++
			if samples == 1 {
				return []UpdateFlowInput{leashInput("old", 2)}
			}
			return []UpdateFlowInput{leashInput("new", 1)}
		}
		stop := make(chan struct{})
		defer close(stop)
		go e.runLoop(stop)
		synctest.Wait()
		if samples != 1 || e.summary()["active_sessions"] != 1 {
			t.Fatal("未建立初始下载会话")
		}

		writeFileT(t, state, "INACTIVE\n")
		synctest.Sleep(2 * time.Second)
		synctest.Wait()
		if samples != 1 || e.summary()["active_sessions"] != 0 || e.LoopMode() != v6EngineModeActive {
			t.Fatal("接口已关时应清理旧会话，只按原周期复查接口")
		}

		writeFileT(t, state, "ACTIVE:ap13\n")
		synctest.Sleep(time.Second)
		synctest.Wait()
		rows := e.ReadOnlySnapshot()["sessions"].([]UpdateLeashSession)
		if samples != 2 || len(rows) != 1 || rows[0].DownBytes != leashMiB {
			t.Fatalf("重开后应在下个周期只计入新下载，采样次数 %d，会话 %+v", samples, rows)
		}
	})
}
