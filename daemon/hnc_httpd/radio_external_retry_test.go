package main

import (
	"context"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"hnc_httpd/internal/qmibands"
)

// This is the narrow window between "independently restored" and
// retiring the local ticket. A call or a missing GET must never force
// the owner to issue another restore command in order to retry.
func TestRadioExternalRecoveryInterrupted(t *testing.T) {
	for _, which := range []string{"call", "get_lost", "wake", "background"} {
		t.Run(which, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := receiptRig(t)
				s, v := guidedTrial(t, r, "nr_pci")
				h, c := http.HandlerFunc(s.apiRadioLock), s.radioTrial
				r.dropAck = true
				lockPost(t, h, lockAction(v, "restore"), 409)
				r.dropAck = false
				for i := 0; i <= modemRecheckLimit; i++ {
					delay := c.monitorLock()
					if delay == 0 {
						break
					}
					time.Sleep(delay)
				}
				v = lockPost(t, h, `{"op":"state"}`, 200)
				if v.State != "recovering" || v.ExternalReview == "" || len(r.writes) != 2 {
					t.Fatal("did not reach external review")
				}
				if which == "wake" {
					// A queued manual wake must not invalidate the ticket
					// returned in the response or send a second CLEAR.
					v = lockPost(t, h, lockAction(v, "restore"), 409)
					reads := r.probes
					if c.monitorLock() != 0 || v.ExternalReview == "" || c.lockStatus().ExternalReview != v.ExternalReview || reads != r.probes {
						t.Fatal("queued wake displaced fresh external confirmation")
					}
				}
				finish := func(ticket string) string { return lockAction(radioLockStatus{Token: ticket}, "finish_external") }
				if which == "call" || which == "get_lost" {
					old := v.ExternalReview
					if which == "call" {
						r.phone.guard = "CALL"
					} else {
						n := 0
						c.modem.run = func(ctx context.Context, job qmibands.ControlJob) qmibands.ControlResult {
							if job.Op == "probe" {
								n++
								if n == 2 {
									return qmibands.ControlResult{}
								}
							}
							return r.run(ctx, job)
						}
					}
					blocked := lockPost(t, h, finish(old), 409)
					if blocked.State != "recovering" || blocked.ExternalReview != "" || !c.ownsRecord() {
						t.Fatal("interrupted review was retired or still armed")
					}
					r.phone.guard = "OK"
					c.modem.run = r.run
					lockPost(t, h, finish(old), 409)
					reads := r.probes
					v = lockPost(t, h, `{"op":"state"}`, 200)
					if reads != r.probes {
						t.Fatal("passive refresh started a radio query")
					}
					lockPost(t, h, lockAction(radioLockStatus{Token: old}, "recheck_external"), 409)
					v = lockPost(t, h, lockAction(v, "recheck_external"), 200)
					if v.ExternalReview == "" || v.ExternalReview == old || v.ExternalReview == v.Token || v.State != "recovering" || r.probes-reads != 2 {
						t.Fatal("no new independent confirmation after successful recheck")
					}
				}
				lockPost(t, h, finish(v.ExternalReview), 200)
				recent, err := s.radioPreference(t.Context(), "state", "")
				if err != nil || recent.RecentLock == nil || recent.RecentLock.State != "ended_external" ||
					recent.RecentLock.Token != "" || recent.RecentLock.ExternalReview != "" {
					t.Fatal("external review outcome missing after app switch")
				}
				time.Sleep(61 * time.Second)
				if later, _ := s.radioPreference(t.Context(), "state", ""); later.RecentLock != nil {
					t.Fatal("stale external outcome")
				}
				if len(r.writes) != 2 || c.trial != nil {
					t.Fatal("retry rewrote a setting or did not retire the record")
				}
			})
		})
	}
}
