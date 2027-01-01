package main

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/capture"
)

// 黑匣子只采热点转发。录制器有独立的来源和寿命，不能随黑匣子一并停掉。
func TestBlackboxCaptureIdle(t *testing.T) {
	for _, state := range []string{"queued", "waiting", "local", "resume"} {
		t.Run(state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &server{hncDir: t.TempDir()}
				run := filepath.Join(s.hncDir, "run")
				if err := os.Mkdir(run, 0700); err != nil {
					t.Fatal(err)
				}
				var ready atomic.Bool
				ready.Store(state == "local")
				rec := capture.NewRecorder(s.hncDir, run, func() (string, string) {
					if ready.Load() {
						return "ok", ""
					}
					return "blind", ""
				})
				defer rec.Close()
				act := Activity{Known: true, HotspotActive: state == "waiting" || state == "resume"}
				changed := make(chan struct{})
				var activityMu sync.Mutex
				s.blackboxActivityHook = func() (<-chan struct{}, Activity) {
					activityMu.Lock()
					defer activityMu.Unlock()
					return changed, act
				}
				setClients := func(n int) {
					activityMu.Lock()
					defer activityMu.Unlock()
					act.ClientsOnline = n
					close(changed)
					changed = make(chan struct{})
				}
				s.blackboxSampleOverride = func(BlackboxTickInput, map[string]rateOut) (BlackboxFrame, *BlackboxIncident) {
					return BlackboxFrame{}, nil
				}
				stop := make(chan struct{})
				defer close(stop)
				go s.StartBlackboxFlightLoop(stop)
				advance := func(d time.Duration) {
					synctest.Wait()
					synctest.Sleep(d)
					synctest.Wait()
				}
				advance(time.Second)
				if resp := actionCaptureRecord(s, map[string]string{"minutes": "1"}); !resp.OK {
					t.Fatal(resp)
				}
				advance(2400 * time.Millisecond)
				if s.blackboxShortCircuits.Load() != 0 || s.blackboxRecordedTicks.Load() != 0 || s.BlackboxLoopMode() != blackboxModeSleeping {
					t.Errorf("空闲 2.4 秒空调用 %d，入帧 %d，模式 %v", s.blackboxShortCircuits.Load(), s.blackboxRecordedTicks.Load(), s.BlackboxLoopMode())
				}
				if state != "queued" {
					advance(7 * time.Second)
					if ready.Load() {
						if rec.Status()["recording"] != true {
							t.Fatal(rec.Status())
						}
						rec.Offer(false, []byte{1, 2, 3, 4}, capture.Event{Kind: capture.EventDNS})
					} else if st := captureRecordStatus(s.hncDir); st["state"] != "waiting" {
						t.Fatal(st)
					}
				}
				if state == "resume" {
					ready.Store(true)
					s.rateMu.Lock()
					s.rates = map[string]rateOut{"02:00:00:00:00:01": {rxBps: 1000}}
					s.rateMu.Unlock()
					setClients(1)
					advance(2400 * time.Millisecond)
					if rec.Status()["recording"] != true || s.blackboxRecordedTicks.Load() != 12 {
						t.Fatalf("客户加入 2.4 秒，录制 %v，采样 %d", rec.Status(), s.blackboxRecordedTicks.Load())
					}
					setClients(0)
					advance(2400 * time.Millisecond)
					if s.blackboxRecordedTicks.Load() != 12 {
						t.Fatal("客户离开后仍入帧")
					}
				}
				if resp := actionCaptureRecordStop(s); !resp.OK {
					t.Fatal(resp)
				}
				ready.Store(true)
				advance(12 * time.Second)
				st := captureRecordStatus(s.hncDir)
				switch state {
				case "queued", "waiting":
					if st["state"] != "cancelled" {
						t.Fatal(st)
					}
				case "local":
					if st["state"] != "saved" {
						t.Fatal(st)
					}
					b, err := os.ReadFile(filepath.Join(s.hncDir, "exports", st["name"].(string)))
					if err != nil || len(b) != 44 || string(b[40:]) != "\x01\x02\x03\x04" {
						t.Fatal(len(b), err)
					}
				}
				if s.blackboxShortCircuits.Load() != 0 || rec.Status()["recording"] != false || s.BlackboxLoopMode() != blackboxModeSleeping {
					t.Fatal("空闲时发生多余唤醒或录制未结束", rec.Status(), s.blackboxShortCircuits.Load())
				}
				t.Logf("空调用 %d，入帧 %d，录制结果 %v", s.blackboxShortCircuits.Load(), s.blackboxRecordedTicks.Load(), st["state"])
			})
		})
	}
}
