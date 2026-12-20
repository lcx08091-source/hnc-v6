package main

import (
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

// Keep the sampler's process table, activity channel and state ring local to
// the test. No host /proc reads, Android commands or real-time waits.
func TestPowerSamplerIdleAndShutdown(t *testing.T) {
	for _, mode := range []string{"stop", "drain", "unchanged", "early-change", "transient"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			for _, sub := range []string{"run", "data"} {
				if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
					t.Fatal(err)
				}
			}
			synctest.Test(t, func(t *testing.T) {
				s := &server{hncDir: dir}
				oldActivity := actState.cur.Load()
				actState.mu.Lock()
				oldCh := actState.ch
				actState.ch = make(chan struct{})
				actState.mu.Unlock()
				powerRuns.mu.Lock()
				oldRuns := powerRuns.m
				powerRuns.m = map[string]powerLoopRun{}
				powerRuns.mu.Unlock()
				powerSt.mu.Lock()
				oldRing, oldLevels, oldFS := powerSt.ring, powerSt.levels, powerSt.fs
				powerSt.ring, powerSt.levels = nil, nil
				powerSt.fs = powerFS{
					ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
					ReadDir:  func(string) ([]string, error) { return nil, os.ErrNotExist },
				}
				powerSt.mu.Unlock()
				defer func() {
					powerSt.mu.Lock()
					powerSt.ring, powerSt.levels, powerSt.fs = oldRing, oldLevels, oldFS
					powerSt.mu.Unlock()
					powerRuns.mu.Lock()
					powerRuns.m = oldRuns
					powerRuns.mu.Unlock()
					actState.mu.Lock()
					actState.ch = oldCh
					actState.cur.Store(oldActivity)
					actState.mu.Unlock()
				}()

				idle := Activity{Known: true, ScreenKnown: true}
				bg := Activity{Known: true, ScreenKnown: true, HotspotActive: true, ClientsOnline: 1}
				activityPublish(idle)
				stop, done := make(chan struct{}), make(chan struct{})
				if mode == "stop" {
					close(stop)
				} else if mode == "drain" {
					s.beginShutdown()
				}
				go func() { defer close(done); s.PowerSamplerLoop(stop) }()
				defer func() {
					if mode != "stop" {
						close(stop)
					}
					<-done
				}()
				check := func(want int) {
					t.Helper()
					synctest.Wait()
					powerSt.mu.Lock()
					got := len(powerSt.ring)
					powerSt.mu.Unlock()
					if got != want {
						t.Fatalf("sampler %s: got %d samples, want %d", mode, got, want)
					}
				}
				if mode == "stop" || mode == "drain" {
					check(0)
					return
				}
				check(1)
				switch mode {
				case "unchanged":
					time.Sleep(2 * time.Minute)
					activityNotifySubscribers()
					check(1)
					time.Sleep(3 * time.Minute)
					check(2)
					// One simulated hour, including the initial sample.
					for minute := 6; minute <= 60; minute++ {
						time.Sleep(time.Minute)
						activityNotifySubscribers()
						check(1 + minute/5)
					}
					t.Log("unchanged level: 13 samples including startup in one simulated hour")
				case "early-change":
					time.Sleep(10 * time.Second)
					activityPublish(bg)
					check(1)
					time.Sleep(50 * time.Second)
					check(2)
				case "transient":
					time.Sleep(10 * time.Second)
					activityPublish(bg)
					check(1)
					time.Sleep(20 * time.Second)
					activityPublish(idle)
					check(1)
					time.Sleep(4*time.Minute + 29*time.Second)
					check(1)
					time.Sleep(time.Second)
					check(2)
				}
			})
		})
	}
}
