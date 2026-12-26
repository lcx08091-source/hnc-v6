package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"hnc_httpd/internal/qmibands"
)

// A distinct lock from another writer should suspend automatic ownership.
func TestRadioServingDoesNotReacquireOtherLock(t *testing.T) {
	for _, scenario := range []string{"before_clear", "after_clear", "after_clear_restart"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := receiptRig(t)
				s, v := guidedTrial(t, r, "nr_pci")
				c, h := s.radioTrial, http.HandlerFunc(s.apiRadioLock)
				was := r.now
				foreign := strings.Repeat("d", 64)
				if scenario == "before_clear" {
					r.now.NRKeys[0] = foreign
				} else {
					checks := 0
					c.modem.run = func(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
						if j.Op == "probe" && len(r.writes) == 2 {
							checks++
							r.now.NRAckOnly[0] = false
							switch checks {
							case 1:
								r.now.NRKeys[0] = "empty"
							case 2:
								r.now.NRKeys[0] = foreign
							}
						}
						return r.run(ctx, j)
					}
				}
				result := lockPost(t, h, lockAction(v, "restore"), 409)
				if result.State != "recovering" || r.now.NRKeys[0] != foreign || !c.ownsRecord() {
					t.Fatalf("unexpected first result %v", result.State)
				}
				if scenario != "before_clear" && !c.trial.Modem.ClearAck {
					t.Fatalf("expected persisted CLEAR ACK")
				}
				n := len(r.writes)
				// Another tool now applies the same target as the original trial.
				r.now = was
				if scenario == "after_clear_restart" {
					c = newRadioTrialController(c.dir)
					s.radioTrial = c
				}
				r.install(s)
				c.monitorLock()
				if len(r.writes) != n || c.trial != nil || c.lockStatus().State != "conflict" {
					t.Errorf("automatic recovery overwrote known external lock (%d to %d writes), result %q", n, len(r.writes), c.lockStatus().State)
				}
			})
		})
	}
}

func TestRadioWithdrawalRequiresLocalAcknowledgement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := receiptRig(t)
		s, _ := guidedTrial(t, r, "nr_pci")
		c := s.radioTrial
		if err := recoverCardOffline(c); err == nil || c.lockStatus().State != "unconfirmed" {
			t.Fatal("missing first uncertainty")
		}
		first := c.lockStatus()
		record, err := os.ReadFile(c.path())
		if err != nil || len(record) > 80 || !strings.Contains(string(record), `"withdrawn":"nr_pci"`) || strings.Contains(string(record), "id") ||
			len(first.Notice) != 32 || first.Token != "" || !c.ownsRecord() || c.trial != nil {
			t.Fatal("not a minimal, inert receipt", err, len(record))
		}
		time.Sleep(2 * time.Minute)
		if c.lockStatus().Notice != first.Notice {
			t.Fatal("notice expired without user action")
		}
		c = newRadioTrialController(c.dir)
		s.radioTrial = c
		r.install(s)
		if err := recoverCardOffline(c); err == nil {
			t.Errorf("second maintenance call returns verified, visible state %q", c.lockStatus().State)
		}
		h := http.HandlerFunc(s.apiRadioLock)
		v := lockPost(t, h, `{"op":"state"}`, 200)
		if v.State != "unconfirmed" || len(v.Notice) != 32 || v.Notice == first.Notice || v.Token != "" {
			t.Fatal("restart lost notice or kept stale nonce", v)
		}
		p, err := s.radioPreference(t.Context(), "state", "")
		if err != nil || p.Lock == nil || p.Lock.Notice != v.Notice || p.State != "readonly" || p.CanTrial || p.Cards != nil || p.CanRestore {
			t.Fatal("preference did not surface notice")
		}
		ack := func(v radioLockStatus) string { return fmt.Sprintf(`{"op":"acknowledge","notice":%q}`, v.Notice) }
		lockPost(t, h, ack(first), 409)
		lockPost(t, h, lockAction(radioLockStatus{Token: v.Notice}, "restore"), 409)
		lockPost(t, h, `{"op":"probe","slot":2,"backend":"qmi"}`, 409)
		lockPost(t, h, strings.TrimSuffix(ack(v), "}")+`,"slot":2}`, 400)
		req := notifReq621("POST", lockPath, ack(v))
		req.RemoteAddr = "192.0.2.44:18421"
		if w := featureResponse630(h, req); w.Code != 403 {
			t.Fatal("remote dismissal", w.Code)
		}
		if !c.ownsRecord() || len(r.writes) != 2 {
			t.Fatal("notice changed without authority")
		}
		if closed := lockPost(t, h, ack(v), 200); closed.State != "idle" || !strings.Contains(closed.Detail, "无法证明") {
			t.Fatal("false unlock claim", closed)
		}
		lockPost(t, h, ack(v), 409)
		if len(r.writes) != 2 || c.notice != nil || recoverCardOffline(newRadioTrialController(c.dir)) != nil {
			t.Fatal("acknowledgement issued a radio command or failed to retire notice")
		}
		probeRig(t, h, 2, "qmi")
	})
}
