package main

import (
	"context"
	"hnc_httpd/internal/qmibands"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func trialLockRig(t *testing.T, backend string) (*lockRig, *server, radioLockStatus) {
	t.Helper()
	r := testModem(t)
	s := r.server()
	h := http.HandlerFunc(s.apiRadioLock)
	offer := probeRig(t, h, 2, backend)
	params := `"family":"nr_pci","band":78,"channel":630048,"scs":30,"pci":0`
	if backend == "android" {
		params = `"family":"lte_channel","band":1,"channel":0`
	}
	v := lockPost(t, h, lockBody(offer, params), 200)
	if v.State != "trial" {
		t.Fatal("trial missing", v)
	}
	return r, s, v
}

func TestRadioModemLifecycle(t *testing.T) {
	for _, backend := range []string{"qmi", "android"} {
		for _, path := range []string{"timeout", "restart", "shutdown", "offline", "sustained_loss", "short_loss", "extend", "call"} {
			t.Run(backend+"_"+path, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					r, s, trial := trialLockRig(t, backend)
					c := s.radioTrial
					h := http.HandlerFunc(s.apiRadioLock)
					if path == "offline" || path == "restart" {
						c = newRadioTrialController(c.dir)
						s.radioTrial = c
						r.install(s)
						if c.loadFailed || c.trial == nil || !c.ownsRecord() {
							t.Fatal("pending lost on restart")
						}
						if path == "offline" {
							if err := recoverCardOffline(c); err != nil {
								t.Fatal(err)
							}
							if !r.stock.Same(r.now) || len(r.writes) != 2 || r.ranges[1] != stockRanges {
								t.Fatal("cleanup did not restore")
							}
							return
						}
					}
					done := make(chan struct{})
					stop := make(chan struct{})
					go func() { defer close(done); s.radioTrialLoop(stop) }()
					defer func() {
						if stop != nil {
							close(stop)
							<-done
						}
					}()
					// Synchronize in both directions with the worker. synctest.Wait
					// observes prior work, it does not protect the next timer callback.
					locked := func(fn func()) { c.mu.Lock(); defer c.mu.Unlock(); fn() }
					writes := func() int { c.mu.Lock(); defer c.mu.Unlock(); return len(r.writes) }
					status := func() radioLockStatus { c.mu.Lock(); defer c.mu.Unlock(); return c.lockStatus() }
					tick := func(d time.Duration) { time.Sleep(d); synctest.Wait() }
					synctest.Wait()
					switch path {
					case "restart": // startup must not resume the trial
						tick(time.Second) // allow the independent delayed GET after the restore frame
					case "timeout":
						tick(58 * time.Second)
						locked(func() {
							if len(r.writes) != 1 || r.probes > 2 {
								t.Fatal("early restore or modem polling")
							}
						})
						tick(4 * time.Second)
					case "shutdown":
						close(stop)
						<-done
						stop = nil
					case "sustained_loss", "short_loss":
						locked(func() { r.phone.links[1] = "DOWN" })
						tick(11 * time.Second)
						if v := status(); v.CanExtend || v.State != "trial" || writes() != 1 {
							t.Fatal("short disconnect ended trial")
						}
						if path == "short_loss" {
							locked(func() { r.phone.links[1] = "UP" })
							tick(15 * time.Second)
							if writes() != 1 || !status().CanExtend {
								t.Fatal("short loss not cleared")
							}
							tick(40 * time.Second)
						} else {
							tick(12 * time.Second)
						}
					case "extend":
						ext := lockPost(t, h, lockAction(trial, "extend"), 200)
						if ext.CanExtend || ext.Token == trial.Token || ext.Seconds < 1799 || writes() != 1 {
							t.Fatal("unexpected repeated write", ext)
						}
						lockPost(t, h, lockAction(trial, "restore"), 409)
						lockPost(t, h, lockAction(ext, "extend"), 409)
						tick(time.Minute)
						if writes() != 1 {
							t.Fatal("extension ignored")
						}
						tick(30 * time.Minute)
					case "call":
						locked(func() { r.phone.guard = "CALL" })
						tick(6 * time.Minute)
						if writes() != 1 || status().State != "recovering" {
							t.Fatal("wrote during a call")
						}
						locked(func() { r.phone.guard = "OK" })
						tick(6 * time.Minute)
					}
					if c.trial != nil || len(r.writes) != 2 || !r.now.Same(r.stock) || r.ranges != [2]string{stockRanges, stockRanges} {
						t.Fatal("incomplete restoration", r.writes, c.lockStatus())
					}
				})
			})
		}
	}
}

func TestRadioModemOwnershipAndLateEffects(t *testing.T) {
	for _, kind := range []string{"wrong_sim", "remap", "other_tool", "helper_denied", "tamper", "temporary_busy", "lost_ack", "stale_ack", "late_effect", "preflight"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := testModem(t)
				s := r.server()
				c := s.radioTrial
				h := http.HandlerFunc(s.apiRadioLock)
				offer := probeRig(t, h, 2, "qmi")
				req := lockBody(offer, `"family":"nr_pci","band":78,"channel":630048,"scs":30,"pci":1`)
				switch kind {
				case "lost_ack":
					r.dropAck = true
					v := lockPost(t, h, req, 409)
					if v.State != "restored" || len(r.writes) != 2 || !r.now.Same(r.stock) {
						t.Fatal("failed to recover after ACK loss", v)
					}
					return
				case "stale_ack", "late_effect":
					r.ignore = true
					v := lockPost(t, h, req, 409)
					if v.State != "recovering" || c.trial == nil || len(r.writes) != 1 {
						t.Fatal("stale first GET trusted", v)
					}
					r.ignore = false
					if kind == "late_effect" {
						time.Sleep(5 * time.Second)
						r.now.NRKeys[0] = c.trial.Modem.QMI.Key
					} else {
						time.Sleep(time.Minute)
					}
					c.monitorLock()
					if c.trial != nil || !r.stock.Same(r.now) || (kind == "late_effect") != (len(r.writes) == 2) {
						t.Fatal("late write lost", r.writes)
					}
					return
				case "preflight":
					r.phone.ids[1] = strings.Repeat("c", 64)
					lockPost(t, h, req, 409)
					if len(r.writes) != 0 || c.trial != nil {
						t.Fatal("preflight accepted wrong SIM")
					}
					return
				}
				v := lockPost(t, h, req, 200)
				restore := lockAction(v, "restore")
				switch kind {
				case "wrong_sim":
					r.phone.ids[0] = strings.Repeat("b", 64)
				case "remap":
					r.now.UIM = [2]int{1, 2}
				case "helper_denied":
					r.phone.guard = "CALL"
				case "other_tool":
					r.now.NRKeys[0] = strings.Repeat("b", 64)
				case "temporary_busy":
					r.deny = true
					for range 6 {
						c.restoreLock(false)
					}
					if c.trial == nil || c.trial.Attempts != cardAutoRestores || len(r.writes) != cardAutoRestores+1 {
						t.Fatal("unbounded or lost retries", r.writes)
					}
					restart := newRadioTrialController(c.dir)
					s.radioTrial = restart
					r.install(s)
					r.deny = false
					restart.restoreLock(false)
					if len(r.writes) != 4 || restart.trial == nil {
						t.Fatal("restart repeated exhausted restore")
					}
					if got := restart.restoreLock(true); got.State != "restored" || len(r.writes) != 5 {
						t.Fatal(got)
					}
					return
				case "tamper":
					b, e := os.ReadFile(c.path())
					if e != nil {
						t.Fatal(e)
					}
					b[len(b)-1] = ' '
					if os.WriteFile(c.path(), b, 0600) != nil {
						t.Fatal("tamper fixture")
					}
				}
				lockPost(t, h, restore, 409)
				if len(r.writes) != 1 || c.trial == nil {
					t.Fatal("foreign change overwritten or evidence lost", r.writes)
				}
			})
		})
	}
}
func TestRadioModemRouting(t *testing.T) {
	for _, kind := range []string{"dds", "temporary", "untyped-active", "untyped-default", "untyped-conflict", "extra", "physical", "diff", "empty", "unknown", "dsda", "external", "nested"} {
		t.Run(kind, func(t *testing.T) {
			r := testModem(t)
			s := r.server()
			h := http.HandlerFunc(s.apiRadioLock)
			body := `{"op":"probe","slot":1}`
			switch kind {
			case "dds":
				r.now.DDS = 1
			case "temporary":
				r.now.DDS = 1
				r.now.Temporary = true
			case "untyped-active", "untyped-default", "untyped-conflict":
				r.now.Untyped = true
				if kind != "untyped-default" {
					r.now.DDS = 1
				}
				if kind == "untyped-conflict" {
					r.phone.role = "1 1"
				}
			case "extra":
				r.physical = "2 1"
			case "physical":
				r.physical = "1 1"
			case "diff":
				r.now.DDS = 0
			case "dsda":
				r.mode = "dsda"
			case "empty":
				r.ranges[0] = ""
				body = `{"op":"probe","backend":"android","slot":1}`
			case "unknown":
				r.now.NRKeys[1] = "unknown"
				v := probeRig(t, h, 1, "qmi")
				lockPost(t, h, lockBody(v, `"family":"nr_channel","band":78,"channel":630048,"scs":30`), 409)
				if len(r.writes) != 0 {
					t.Fatal("wrote with unknown lock state")
				}
				return
			case "external":
				r.now.LTEKeys[1] = "other"
			case "nested":
				s.radioTrial.mu.Lock()
				lockPost(t, h, body, 409)
				s.radioTrial.mu.Unlock()
				s.radioAPI.preferenceMu.Lock()
				lockPost(t, h, body, 409)
				s.radioAPI.preferenceMu.Unlock()
				if r.probes != 0 {
					t.Fatal("overlap")
				}
				return
			}
			v := lockPost(t, h, body, 200)
			if good := kind == "temporary" || kind == "diff" || kind == "untyped-active" || kind == "untyped-default"; (v.State == "ready") != good || (v.Token != "") != good || len(r.writes) != 0 {
				t.Fatal(v)
			}
		})
	}
}

func TestRadioModemNoPlatformCommandOnHost(t *testing.T) {
	c := newRadioTrialController(t.TempDir())
	c.bridge = func(context.Context, string) string { t.Fatal("unowned helper"); return "" }
	if c.workerOwns(t.Context(), qmibands.ControlJob{Op: "restore"}) {
		t.Fatal("no journal")
	}
}

func TestRadioModemRefusalDoesNotOwnEqualExternalTarget(t *testing.T) {
	for _, tc := range []struct{ backend, refusal string }{
		{"qmi", ""}, {"qmi", "no-start"}, {"android", ""},
		{"android", "RANGE_STATE"}, {"android", "RANGE_FRAMEWORK"},
		{"android", "NOT_SENT UNAVAILABLE"}, {"android", "NOT_SENT DENIED"},
	} {
		backend := tc.backend
		t.Run(strings.TrimSpace(backend+" "+tc.refusal), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := testModem(t)
				s := r.server()
				h := http.HandlerFunc(s.apiRadioLock)
				v := probeRig(t, h, 2, backend)
				body := lockBody(v, `"family":"lte","bands":[1]`)
				// Another writer has already installed the exact requested target.
				if backend == "qmi" {
					before := r.now.Profiles[0]
					before.LTE = [32]byte{0: 1, 31: 0x80}
					before.Legacy = [8]byte{0: 1}
					r.now.Profiles[0] = before
				} else {
					r.ranges[1] = "1:1,2:-;2:1,8:-;3:1:-;6:41,78:-"
				}
				expected, hal := r.now, r.ranges
				called := tc.refusal == ""
				if tc.refusal == "no-start" {
					s.radioTrial.modem.run = func(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
						if j.Op != "apply" {
							return r.run(ctx, j)
						}
						called = true
						// A canceled context cannot start a worker, even on Android.
						canceled, cancel := context.WithCancel(ctx)
						cancel()
						return androidModem(canceled, j)
					}
				} else if tc.refusal != "" {
					s.radioTrial.bridge = func(ctx context.Context, line string) string {
						if strings.HasPrefix(line, "RANGE_SET ") {
							called = true
							return tc.refusal
						}
						return r.bridge(ctx, line)
					}
				}
				result := lockPost(t, h, body, 409)
				if !called || result.State != "conflict" || s.radioTrial.trial != nil || len(r.writes) != 0 || !r.now.Same(expected) || r.ranges != hal {
					t.Fatal("adopted a foreign change", result, r.writes)
				}
			})
		})
	}
}

func TestRadioModemDispatchDuringDataHandover(t *testing.T) {
	for _, stage := range []string{"phone", "modem", "both"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, s, _ := trialLockRig(t, "qmi")
				c := s.radioTrial
				if stage == "both" {
					// Complete handover before entering recovery is permitted.
					r.phone.role = "2 2"
					r.now.DDS = 1
				}
				c.modem.run = func(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
					if j.Op == "restore" {
						switch stage {
						case "phone":
							r.phone.role = "2 2"
						case "modem":
							r.now.DDS = 1
						}
						d := newRadioTrialController(c.dir)
						d.bridge = r.bridge
						if !d.workerOwns(ctx, j) {
							return qmibands.ControlResult{State: qmibands.Ambiguous, NotSent: true}
						}
					}
					return r.run(ctx, j)
				}
				v := c.restoreLock(true)
				if stage != "both" {
					if len(r.writes) != 1 || c.trial == nil || v.State != "recovering" {
						t.Fatal("restore despite contradictory data subscriptions", r.writes, v)
					}
					r.phone.role = "2 2"
					r.now.DDS = 1
					v = c.restoreLock(true)
				}
				if v.State != "restored" || c.trial != nil || len(r.writes) != 2 || r.now.NRKeys[0] != "empty" {
					t.Fatal("failed to restore on confirmed new route", r.writes, v)
				}
			})
		})
	}
}

func TestRadioModemRangeRecoveryWithUnavailablePeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s, _ := trialLockRig(t, "android")
		c := s.radioTrial
		c.bridge = func(ctx context.Context, line string) string {
			out := r.bridge(ctx, line)
			if line == "CHECK" {
				f := strings.Split(out, " ")
				f[4] = "UNAVAILABLE"
				return strings.Join(f, " ")
			}
			return out
		}
		v := c.restoreLock(true)
		if v.State != "conflict" || c.trial != nil || len(r.writes) != 2 || r.writes[1] != "RANGE_RESTORE2" || r.ranges[1] != stockRanges {
			t.Fatal("target not restored or inaccessible peer reported as checked", r.writes, v)
		}
	})
}

func TestRadioModemDistinctRateLimits(t *testing.T) {
	r := testModem(t)
	s := r.server()
	h := http.HandlerFunc(s.apiRadioLock)
	first := probeRig(t, h, 1, "qmi")
	second := probeRig(t, h, 1, "android")
	lockPost(t, h, `{"op":"probe","slot":2}`, 429)
	lockPost(t, h, `{"op":"probe","slot":1,"backend":"android"}`, 429)
	if first.Token == second.Token || len(r.writes) != 0 {
		t.Fatal("backend switch shared an offer or dispatched a change")
	}
}
