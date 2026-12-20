package main

import (
	"testing"
	"time"

	"hnc.io/dpid/shm"
)

func TestPowerStopWhileLoadingFlags(t *testing.T) {
	stop := make(chan struct{})
	if powerWait(stop, "app_usage", time.Now().Add(-time.Hour), func() loopFlags {
		close(stop)
		return loopFlags{}
	}) {
		t.Fatal("queued an overdue sample after shutdown began while reading policy")
	}
}

func TestPowerThermalBackgroundAccounting(t *testing.T) {
	defer actState.cur.Store(actState.cur.Load())
	defer appTimeCapSec.Store(appTimeCapSec.Load())
	appUsage.mu.Lock()
	oldTick := appTimeLastTick
	appUsage.mu.Unlock()
	defer func() {
		appUsage.mu.Lock()
		appTimeLastTick = oldTick
		appUsage.mu.Unlock()
	}()
	powerRuns.mu.Lock()
	oldRun, hadRun := powerRuns.m["app_usage"]
	powerRuns.mu.Unlock()
	defer func() {
		powerRuns.mu.Lock()
		if hadRun {
			powerRuns.m["app_usage"] = oldRun
		} else {
			delete(powerRuns.m, "app_usage")
		}
		powerRuns.mu.Unlock()
	}()

	bg := Activity{Known: true, ScreenKnown: true, HotspotActive: true, ClientsOnline: 1}
	active, idle := bg, bg
	active.ScreenOn = true
	idle.ClientsOnline = 0
	for _, tc := range []struct {
		name    string
		start   Activity
		events  []Activity
		elapsed time.Duration
		want    int
	}{
		{"background", bg, nil, 60 * time.Second, 60},
		{"thermal-slack", bg, nil, 65 * time.Second, 65},
		{"stall", bg, nil, 71 * time.Second, 10},
		{"active", active, nil, 20 * time.Second, 20},
		{"wake", bg, []Activity{active}, 50 * time.Second, 50},
		{"no-clients", idle, nil, 60 * time.Second, 10},
		{"joined", idle, []Activity{active}, 50 * time.Second, 10},
		{"coalesced", bg, []Activity{idle, active}, 50 * time.Second, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			activityPublish(tc.start)
			w := newAppUsageWindow()
			flags := func() loopFlags { return loopFlags{CtPrecise: true, ThermoStage1: true} }
			now := time.Now()
			last := now.Add(-tc.elapsed)
			events := tc.events
			ok := powerWaitObserved(nil, "app_usage", last, flags, func(a Activity, d time.Duration) {
				w.observe(a, d)
				if a.computeLevel() == lvlBackground && d != time.Minute {
					t.Fatalf("background polling changed: %v", d)
				}
				for _, event := range events {
					activityPublish(event)
				}
				events = nil
			})
			if !ok {
				t.Fatal("unexpected cancellation")
			}
			appUsage.mu.Lock()
			appTimeLastTick = last
			appUsage.mu.Unlock()
			w.prepare(tc.elapsed)
			appUsage.mu.Lock()
			got := appTimeTickSec(now)
			appUsage.mu.Unlock()
			if got != tc.want {
				t.Fatalf("elapsed %v, accounted %ds want %ds (cap=%ds)", tc.elapsed, got, tc.want, appTimeTickCap())
			}
		})
	}
	for _, a := range []Activity{bg, active} {
		for _, f := range []loopFlags{{CtPrecise: true, ThermoStage1: true, Enforcing: true}, {ThermoStage1: true}} {
			if d, _ := powerInterval("app_usage", a, f); d != appUsageEvery {
				t.Fatalf("enforcement or imprecise period changed: %v", d)
			}
		}
	}
}

func TestPowerActivityWriteOnResume(t *testing.T) {
	previous := Activity{Known: true, Ts: 1700000000}
	for _, delta := range []int64{-1, 1, 59, 60, 7200} {
		current := previous
		current.Ts += delta
		current.LastAPIAgoS++
		if got := activityWriteDue(previous, current); got != (delta < 0 || delta >= 60) {
			t.Errorf("refresh at delta=%d got=%t", delta, got)
		}
		current.ScreenKnown = true
		if !activityWriteDue(previous, current) {
			t.Fatal("state change was suppressed")
		}
	}
}

func TestPowerScreenAODAfterDarkFrame(t *testing.T) {
	const panel = "/sys/class/backlight/panel0/brightness"
	for _, brightness := range []string{"24", "256"} {
		t.Run(brightness, func(t *testing.T) {
			f := &fakeScreen{files: map[string]string{panel: "0"}, power: dumpsysPowerAsleep, now: time.Unix(1700000000, 0)}
			p := f.prober()
			if on, known, _ := p.probe(); on || !known {
				t.Fatalf("initial dark frame: on=%t known=%t", on, known)
			}
			f.files[panel], f.power = brightness, dumpsysPowerDozing
			f.now = f.now.Add(activityProbeEvery)
			if on, known, src := p.probe(); on || !known || src != "power" {
				t.Fatalf("AOD mistaken for screen-on: on=%t known=%t src=%s calls=%d", on, known, src, f.calls)
			}
			// Stable AOD must respect the regular framework query interval.
			f.now = f.now.Add(activityProbeEvery)
			if on, known, _ := p.probe(); on || !known || f.calls != 2 {
				t.Fatalf("unstable idle screen: on=%t known=%t calls=%d", on, known, f.calls)
			}
		})
	}
}

func TestPowerWebUIIncludesSuspend(t *testing.T) {
	defer webuiLastHit.Store(webuiLastHit.Load())
	defer actState.cur.Store(actState.cur.Load())
	actState.cur.Store(&Activity{WebUIActive: true})
	before := shm.MonotonicNs()
	powerNoteAPIHit(time.Now())
	hit := webuiLastHit.Load()
	after := shm.MonotonicNs()
	if hit < before || hit > after {
		t.Fatalf("WebUI activity uses a different clock from suspend-aware uptime: hit=%d expected in [%d,%d]", hit, before, after)
	}
	if after > int64(90*time.Second) && sseConns.Load() == 0 {
		webuiLastHit.Store(after - int64(90*time.Second))
		if active, ago, _ := webuiState(time.Now().Add(-time.Hour)); active || ago < 90 {
			t.Fatalf("stale WebUI activity survived a clock correction: active=%t age=%d", active, ago)
		}
	}
}
