package main

import (
	"context"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func reviewBody(v radioLockStatus, attrs string) string {
	return strings.Replace(lockBody(v, attrs), `"apply"`, `"review"`, 1)
}

func TestRadioModemReview(t *testing.T) {
	for _, tc := range []struct{ backend, good, bad, reason string }{
		{"qmi", `"family":"nr_pci","band":78,"channel":630048,"pci":0,"scs":30`,
			`"family":"nr_pci","band":78,"channel":630049,"pci":0,"scs":30`, "SSB"},
		{"qmi", `"family":"lte_pci","band":3,"channel":1800,"pci":503`,
			`"family":"lte_pci","band":3,"channel":1200,"pci":503`, "16 位"},
		{"android", `"family":"lte_channel","band":1,"channel":0`,
			`"family":"lte_channel","band":1,"channel":1300`, "下行"},
	} {
		t.Run(tc.backend+"_"+tc.reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := testModem(t)
				r.now.LTEFull = false
				s := r.server()
				h := http.HandlerFunc(s.apiRadioLock)
				c := s.radioTrial
				v := probeRig(t, h, 2, tc.backend)
				if v.Targets == nil || !slices.Equal(v.Targets.LTE, []int{1, 3, 41}) {
					t.Fatal("missing target filters", v.Targets)
				}
				if tc.backend == "qmi" && (!slices.Contains(v.Options.LTE, 66) || !slices.Equal(v.Targets.SCS[78], []int{30})) {
					t.Fatal("frequency rules leaked into band choices or invalid spacing offered")
				}
				probes, until, bridge := r.probes, c.modem.offer.expires, c.bridge
				c.bridge = func(context.Context, string) string { t.Fatal("review accessed phone"); return "" }
				bad := lockPost(t, h, reviewBody(v, tc.bad), 409)
				if bad.State != "invalid" || !strings.Contains(bad.Detail, tc.reason) || bad.Token != "" || strings.Contains(bad.Detail, "630049") {
					t.Fatal("invalid preview feedback", bad.State)
				}
				other := v
				other.Slot = 1
				if wrong := lockPost(t, h, reviewBody(other, tc.good), 409); wrong.State != "expired" {
					t.Fatal("wrong slot accepted")
				}
				ok := lockPost(t, h, reviewBody(v, tc.good), 200)
				if ok.State != "reviewed" || ok.Token != "" || ok.Slot != 2 || ok.Family == "" || c.trial != nil ||
					r.probes != probes || !c.modem.offer.expires.Equal(until) || c.modem.offer.token != v.Token || len(r.writes) > 0 {
					t.Fatal("review consumed or extended offer, touched modem, or started trial", ok.State)
				}
				if _, err := os.Stat(c.path()); !os.IsNotExist(err) {
					t.Fatal("review created a journal")
				}
				c.bridge = bridge
				applied := lockPost(t, h, lockBody(v, tc.good), 200)
				if applied.State != "trial" || len(r.writes) != 1 {
					t.Fatal("valid request after review failed")
				}
				lockPost(t, h, reviewBody(v, tc.good), 409)
				lockPost(t, h, lockAction(applied, "restore"), 200)
				if len(r.writes) != 2 {
					t.Fatal("review replayed a request")
				}
			})
		})
	}
}

func TestRadioModemOfferLifetime(t *testing.T) {
	for _, reason := range []string{"settings", "expiry", "older", "card-change"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := testModem(t)
				s := r.server()
				c := s.radioTrial
				h := http.HandlerFunc(s.apiRadioLock)
				first := probeRig(t, h, 2, "qmi")
				const fields = `"family":"sa","bands":[78]`
				lockPost(t, h, reviewBody(first, fields), 200)
				switch reason {
				case "settings":
					run := c.run
					c.run = func(ctx context.Context, name string, args ...string) (string, error) {
						if name == "am" {
							return "Status: ok", nil
						}
						return run(ctx, name, args...)
					}
					if p, e := s.radioPreference(t.Context(), "settings", ""); e != nil || p.State != "settings" {
						t.Fatal("failed to open settings", e)
					}
				case "expiry":
					time.Sleep(121 * time.Second)
				case "older":
					time.Sleep(4 * time.Second)
					second := probeRig(t, h, 2, "qmi")
					lockPost(t, h, lockBody(first, fields), 409)
					if len(r.writes) != 0 {
						t.Fatal("stale request wrote")
					}
					a := lockPost(t, h, lockBody(second, fields), 200)
					lockPost(t, h, lockAction(a, "restore"), 200)
					if len(r.writes) != 2 {
						t.Fatal("stale request destroyed new offer")
					}
					return
				case "card-change":
					r.phone.ids[1] = strings.Repeat("e", 64)
				}
				if reason != "card-change" {
					if p := lockPost(t, h, reviewBody(first, fields), 409); p.State != "expired" {
						t.Fatal("old offer still accepted")
					}
				}
				lockPost(t, h, lockBody(first, fields), 409)
				if len(r.writes) > 0 || c.trial != nil {
					t.Fatal("stale authorization reached write path")
				}
			})
		})
	}
}

// Exercise contention at the actual lifecycle boundary. A status read
// cannot take the writer lock while the asynchronous restore owns it.
func TestRadioModemExpiryReceipt(t *testing.T) {
	for _, backend := range []string{"qmi", "android", "preference"} {
		t.Run(backend, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var s *server
				var writes *[]string
				var seconds int
				var h http.HandlerFunc
				path := lockPath
				if backend == "preference" {
					r := testPhone(t)
					s = notifServer621(t)
					s.radioTrial.bridge = r.run
					s.radioTrial.settings = true
					seconds = trialOp(t, s, "disable_nr", selectedTicket(t, s, 2), "trial").Seconds
					h, path = s.apiRadioPreference, "/api/radio/preference"
					writes = &r.writes
				} else {
					r, server, v := trialLockRig(t, backend)
					s, seconds, h, writes = server, v.Seconds, server.apiRadioLock, &r.writes
				}
				bridge := s.radioTrial.bridge
				s.radioTrial.bridge = func(ctx context.Context, line string) string {
					time.Sleep(150 * time.Millisecond)
					return bridge(ctx, line)
				}
				stop, done := make(chan struct{}), make(chan struct{})
				go func() { defer close(done); s.radioTrialLoop(stop) }()
				defer func() { close(stop); <-done }()
				synctest.Wait()
				time.Sleep(time.Duration(seconds)*time.Second + 120*time.Millisecond)
				synctest.Wait()
				w := featureResponse630(h, notifReq621("POST", path, `{"op":"state"}`))
				if w.Code != 409 || !strings.Contains(w.Body.String(), `"error":"busy"`) {
					t.Fatalf("unclassified expiry contention %d %s", w.Code, w.Body)
				}
				time.Sleep(4 * time.Second)
				synctest.Wait()
				if backend == "preference" {
					trialOp(t, s, "state", "", "restored")
				} else {
					if status := lockPost(t, h, `{"op":"state"}`, 200); status.State != "restored" {
						t.Fatal("missing receipt", status.State)
					}
					got, err := s.radioPreference(t.Context(), "state", "")
					recent := got.RecentLock
					if err != nil || got.Lock != nil || got.Cards == nil || recent == nil || recent.State != "restored" || recent.Slot != 2 ||
						recent.Backend != backend || recent.Token != "" || recent.CanExtend {
						t.Fatal("lost recent receipt on return")
					}
					time.Sleep(61 * time.Second)
					if later, _ := s.radioPreference(t.Context(), "state", ""); later.RecentLock != nil {
						t.Fatal("stale receipt")
					}
				}
				if len(*writes) != 2 {
					t.Fatal("unexpected writes", len(*writes))
				}
			})
		})
	}
}

// A fresh readback has just checked the selected slot. Do not occupy
// the controller with a second app_process before the first user action.
func TestRadioModemFirstAction(t *testing.T) {
	for _, backend := range []string{"qmi", "android"} {
		for _, op := range []string{"restore", "extend"} {
			t.Run(backend+"_"+op, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					r, s, trial := trialLockRig(t, backend)
					c := s.radioTrial
					bridge := c.bridge
					c.bridge = func(ctx context.Context, line string) string {
						time.Sleep(350 * time.Millisecond)
						return bridge(ctx, line)
					}
					stop, done := make(chan struct{}), make(chan struct{})
					go func() { defer close(done); s.radioTrialLoop(stop) }()
					defer func() { close(stop); <-done }()
					synctest.Wait()
					time.Sleep(150 * time.Millisecond)
					v := lockPost(t, http.HandlerFunc(s.apiRadioLock), lockAction(trial, op), 200)
					if op == "restore" {
						if v.State != "restored" || !r.stock.Same(r.now) || r.ranges[1] != stockRanges || len(r.writes) != 2 {
							t.Fatal("first restore was not verified")
						}
						return
					}
					if v.State != "trial" || v.CanExtend || v.Token == trial.Token || len(r.writes) != 1 {
						t.Fatal("first extension was not verified")
					}
					// Loss on the first periodic check must still trigger early recovery.
					c.mu.Lock()
					r.phone.links[1] = "DOWN"
					c.mu.Unlock()
					time.Sleep(25 * time.Second)
					synctest.Wait()
					c.mu.Lock()
					defer c.mu.Unlock()
					if c.trial != nil || len(r.writes) != 2 || r.ranges[1] != stockRanges || !r.stock.Same(r.now) {
						t.Fatal("data-loss recovery missed after immediate extension")
					}
				})
			})
		}
	}
}

func TestRadioModemLossDuringReadback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := testModem(t)
		s := r.server()
		h := http.HandlerFunc(s.apiRadioLock)
		probe := probeRig(t, h, 2, "qmi")
		r.phone.intercept = func(line string) string {
			if line == "READ" && len(r.writes) == 1 {
				r.phone.links[1] = "DOWN"
			}
			return ""
		}
		v := lockPost(t, h, lockBody(probe, `"family":"sa","bands":[78]`), 200)
		if v.State != "trial" || v.CanExtend || !strings.Contains(v.Detail, "断开") {
			t.Fatal("known loss not reflected in first response")
		}
		stop, done := make(chan struct{}), make(chan struct{})
		go func() { defer close(done); s.radioTrialLoop(stop) }()
		defer func() { close(stop); <-done }()
		time.Sleep(14 * time.Second)
		synctest.Wait()
		c := s.radioTrial
		c.mu.Lock()
		if len(r.writes) != 1 {
			c.mu.Unlock()
			t.Fatal("did not allow a transient disconnect")
		}
		c.mu.Unlock()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.trial != nil || len(r.writes) != 2 || !r.stock.Same(r.now) {
			t.Fatal("loss recovery did not start with verified readback")
		}
	})
}

func TestRadioCardsFirstAction(t *testing.T) {
	for _, op := range []string{"keep", "restore"} {
		t.Run(op, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := testPhone(t)
				s := p.server()
				v := trialOp(t, s, "disable_nr", selectedTicket(t, s, 2), "trial")
				p.intercept = func(string) string {
					time.Sleep(350 * time.Millisecond)
					return ""
				}
				done, stop := make(chan struct{}), make(chan struct{})
				go func() { defer close(done); s.radioTrialLoop(stop) }()
				defer func() { close(stop); <-done }()
				synctest.Wait()
				time.Sleep(150 * time.Millisecond)
				if op == "keep" {
					trialOp(t, s, op, v.Token, "kept")
					if len(p.writes) != 1 || p.masks != [2]int{790535, 266247} {
						t.Fatal("failed to retain the selected card")
					}
				} else {
					trialOp(t, s, op, v.Token, "restored")
					if len(p.writes) != 2 || p.masks != [2]int{790535, 790535} {
						t.Fatal("failed to restore the selected card")
					}
				}
			})
		})
	}
}

func TestRadioModemJournalLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s, v := trialLockRig(t, "qmi")
		h := http.HandlerFunc(s.apiRadioLock)
		if err := os.Remove(s.radioTrial.path()); err != nil {
			t.Fatal(err)
		}
		for _, status := range []radioLockStatus{lockPost(t, h, lockAction(v, "extend"), 409), lockPost(t, h, `{"op":"state"}`, 200)} {
			if status.State != "conflict" || status.CanExtend || status.Token != "" || len(r.writes) != 1 || s.radioTrial.modem.extended {
				t.Fatal("journal missing but trial shown as extendable", status.State)
			}
		}
	})
}
