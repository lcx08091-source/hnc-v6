package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"hnc_httpd/internal/qmibands"
)

// If the modem no longer reports a target and the CLEAR receipt was
// lost, automatic recovery must never assume a successful release.
// Manual closure is local, explicit, rechecked and non-writing.
func TestRadioExternalRecoveryReview(t *testing.T) {
	for _, which := range []string{"manual", "live_again", "other_card", "call", "restart", "second_get_changed", "refused", "unconfirmed"} {
		t.Run(which, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := receiptRig(t)
				s, trial := guidedTrial(t, r, "nr_pci")
				c, h := s.radioTrial, http.HandlerFunc(s.apiRadioLock)
				current := r.now
				lockPost(t, h, lockAction(trial, "finish_external"), 409)
				r.dropAck = which != "unconfirmed"
				first := lockPost(t, h, lockAction(trial, "restore"), 409)
				if first.ExternalReview != "" {
					t.Fatal("early closure")
				}
				if which == "unconfirmed" {
					if first.State != "unconfirmed" || first.Notice == "" {
						t.Fatal(first)
					}
					lockPost(t, h, lockAction(radioLockStatus{Token: first.Notice}, "finish_external"), 409)
					return
				}
				if first.State != "recovering" || len(r.writes) != 2 {
					t.Fatal("SET or CLEAR unexpectedly repeated")
				}
				r.dropAck = false
				for i := 0; i <= modemRecheckLimit; i++ {
					delay := c.monitorLock()
					if delay == 0 {
						break
					}
					if c.lockStatus().ExternalReview != "" {
						t.Fatal("review offered during retry")
					}
					time.Sleep(delay)
				}
				v := lockPost(t, h, `{"op":"state"}`, 200)
				if len(v.ExternalReview) != 32 || v.ExternalReview == v.Token || v.State != "recovering" || !v.ReceiptOnly || len(r.writes) != 2 || !c.ownsRecord() {
					t.Fatal("unknown result not retained for local review", v.State)
				}
				finish := lockAction(radioLockStatus{Token: v.ExternalReview}, "finish_external")
				lockPost(t, h, lockAction(v, "finish_external"), 409)
				lockPost(t, h, strings.TrimSuffix(finish, "}")+`,"accept_unknown":true}`, 400)
				req := notifReq621("POST", lockPath, finish)
				req.RemoteAddr = "192.0.2.44:18421"
				if w := featureResponse630(h, req); w.Code != 403 {
					t.Fatal("remote review", w.Code)
				}
				switch which {
				case "live_again":
					r.now = current
				case "other_card":
					r.phone.ids[1] = strings.Repeat("1", 64)
				case "call":
					r.phone.guard = "CALL"
				case "restart":
					s.radioTrial = newRadioTrialController(c.dir)
					r.install(s)
					c = s.radioTrial
				case "refused":
					simFor(s.hncDir).hasDev.Store(true)
				case "second_get_changed":
					checked := 0
					c.modem.run = func(ctx context.Context, job qmibands.ControlJob) qmibands.ControlResult {
						if job.Op == "probe" {
							checked++
							if checked == 2 {
								r.now = current
							}
						}
						return r.run(ctx, job)
					}
				}
				if which == "manual" {
					probes := r.probes
					result := lockPost(t, h, finish, 200)
					if result.State != "ended_external" || result.Token != "" || !strings.Contains(result.Detail, "无法确认") ||
						c.trial != nil || c.notice != nil || r.probes-probes != 2 || recoverCardOffline(newRadioTrialController(c.dir)) != nil {
						t.Fatal("closure misreported, unverified or missing")
					}
					lockPost(t, h, finish, 409)
					got, err := s.radioPreference(t.Context(), "state", "")
					recent := got.RecentLock
					if err != nil || got.Lock != nil || got.Cards == nil || recent == nil || recent.State != result.State ||
						recent.Detail != result.Detail || recent.Slot != result.Slot || recent.Family != result.Family ||
						recent.Token != "" || recent.ExternalReview != "" || recent.Notice != "" {
						t.Fatal("lost or actionable external review result after returning to the page")
					}
					time.Sleep(61 * time.Second)
					if later, _ := s.radioPreference(t.Context(), "state", ""); later.RecentLock != nil {
						t.Fatal("expired external review result")
					}
				} else {
					lockPost(t, h, finish, 409)
					if !c.ownsRecord() {
						t.Fatal("stale or unauthorized closure")
					}
				}
				if len(r.writes) != 2 {
					t.Fatal("external review issued a radio command", r.writes)
				}
			})
		})
	}
}

func TestRadioExternalReviewSurvivesWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := receiptRig(t)
		s, trial := guidedTrial(t, r, "nr_channel")
		h := http.HandlerFunc(s.apiRadioLock)
		r.dropAck = true
		recovering := lockPost(t, h, lockAction(trial, "restore"), 409)
		r.dropAck = false
		stop, done := make(chan struct{}), make(chan struct{})
		go func() { defer close(done); s.radioTrialLoop(stop) }()
		defer func() { close(stop); <-done }()
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		// 主动重读后的后台唤醒不得使刚发给本机页面的核对结果失效。
		v := lockPost(t, h, lockAction(recovering, "restore"), 409)
		if v.State != "recovering" || len(v.ExternalReview) != 32 {
			t.Fatal("no manual review after exhausted automatic recovery")
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		end := lockPost(t, h, lockAction(radioLockStatus{Token: v.ExternalReview}, "finish_external"), 200)
		if end.State != "ended_external" || len(r.writes) != 2 || s.radioTrial.trial != nil {
			t.Fatal("unexpected command or unfinished external review")
		}
	})
}

func TestRadioExternalRequiresStableDataRole(t *testing.T) {
	for _, mode := range []string{"missing-at-offer", "missing-at-finish", "missing-active-only", "changed-in-pair", "changed-since-offer", "dds-lost", "dds-conflict", "stable", "stable-no-dds"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := receiptRig(t)
				if strings.HasPrefix(mode, "missing") || mode == "stable-no-dds" || mode == "changed-since-offer" {
					r.stock.DDS, r.now.DDS = 0, 0
				}
				s, trial := guidedTrial(t, r, "nr_channel")
				h, c := http.HandlerFunc(s.apiRadioLock), s.radioTrial
				r.dropAck = true
				lockPost(t, h, lockAction(trial, "restore"), 409)
				r.dropAck = false
				if mode == "missing-at-offer" {
					r.phone.role = "0 0"
				}
				for i := 0; i <= modemRecheckLimit; i++ {
					delay := c.monitorLock()
					if delay == 0 {
						break
					}
					time.Sleep(delay)
				}
				status := lockPost(t, h, `{"op":"state"}`, 200)
				if status.State != "recovering" || !c.ownsRecord() || len(r.writes) != 2 {
					t.Fatal(status, r.writes)
				}
				review := func(ticket string) string { return lockAction(radioLockStatus{Token: ticket}, "finish_external") }
				switch mode {
				case "missing-at-offer":
					if status.ExternalReview != "" || !status.CanRecheckExternal {
						t.Fatal("证据缺失时不应签发确认凭据", status)
					}
					status = lockPost(t, h, lockAction(status, "recheck_external"), 409)
				case "missing-at-finish":
					r.phone.role = "0 0"
				case "missing-active-only":
					r.phone.role = "0 1"
				case "changed-in-pair":
					n := 0
					c.bridge = func(ctx context.Context, op string) string {
						if op == "MAP" {
							n++
							if n == 2 {
								r.phone.role = "1 1"
								r.phone.links = [2]string{"UP", "DOWN"}
							}
						}
						return r.bridge(ctx, op)
					}
				case "changed-since-offer":
					r.phone.role = "2 2"
				case "dds-lost":
					r.now.DDS = 0
				case "dds-conflict":
					r.phone.role = "2 2"
				}
				if !strings.HasPrefix(mode, "stable") {
					if mode != "missing-at-offer" {
						if status.ExternalReview == "" {
							t.Fatal("缺少确认凭据")
						}
						status = lockPost(t, h, review(status.ExternalReview), 409)
					}
					if status.State != "recovering" || status.ExternalReview != "" || !status.CanRecheckExternal || !c.ownsRecord() {
						t.Fatal("未保留待恢复记录", status)
					}
					r.now.DDS = r.stock.DDS
					r.phone.role = "2 1"
					r.phone.links = [2]string{"DOWN", "UP"}
					c.bridge = r.bridge
					status = lockPost(t, h, lockAction(status, "recheck_external"), 200)
				}
				before := r.probes
				end := lockPost(t, h, review(status.ExternalReview), 200)
				if end.State != "ended_external" || r.probes-before != 2 || c.trial != nil || len(r.writes) != 2 || len(r.phone.writes) != 0 {
					t.Fatal(end, r.writes)
				}
			})
		})
	}
}
