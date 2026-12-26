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
	for _, scenario := range []string{"before_clear", "at_worker", "at_worker_restart", "after_clear", "after_clear_restart"} {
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
						if j.Op == "restore" && strings.HasPrefix(scenario, "at_worker") {
							// The new value appears only between the controller's GET
							// and the worker's final, bound pre-dispatch GET.
							r.now.NRKeys[0] = foreign
							defer func() { r.now = was }()
						}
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
				if result.State != "recovering" || (!strings.HasPrefix(scenario, "at_worker") && r.now.NRKeys[0] != foreign) || !c.ownsRecord() {
					t.Fatalf("unexpected first result %v", result.State)
				}
				if strings.HasPrefix(scenario, "at_worker") && len(r.writes) != 1 {
					t.Fatal("worker dispatched despite third value")
				}
				if strings.HasPrefix(scenario, "after_clear") && !c.trial.Modem.ClearAck {
					t.Fatalf("expected persisted CLEAR ACK")
				}
				n := len(r.writes)
				// Another tool now applies the same target as the original trial.
				r.now = was
				if strings.HasSuffix(scenario, "_restart") {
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

// A stable third HAL table observed by the Android writer has the same
// ownership consequence as one observed by the daemon.
func TestRadioRangeReplacementBeforeDispatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s, _ := trialLockRig(t, "android")
		c := s.radioTrial
		target := r.ranges[1]
		c.bridge = func(ctx context.Context, line string) string {
			if strings.HasPrefix(line, "RANGE_RESTORE ") {
				return "NOT_SENT RANGE_REPLACED"
			}
			return r.bridge(ctx, line)
		}
		c.restoreLock(true)
		if len(r.writes) != 1 || !c.ownsRecord() {
			t.Fatal("worker refused but record lost")
		}
		s.radioTrial = newRadioTrialController(c.dir)
		r.install(s)
		s.radioTrial.monitorLock()
		if len(r.writes) != 1 || r.ranges[1] != target || s.radioTrial.trial != nil || s.radioTrial.lockStatus().State != "conflict" {
			t.Fatal("overwrote a replacement after reload")
		}
	})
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

func TestRadioServingReboundDisplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := receiptRig(t)
		s := r.server()
		c := s.radioTrial
		h := http.HandlerFunc(s.apiRadioLock)
		o := probeRig(t, h, 2, "qmi")
		v := lockPost(t, h, readServingBody(o), 200)
		observed := false
		c.modem.run = func(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
			if j.Op == "serving" && len(r.writes) == 1 {
				p := c.trial.Modem.QMI
				if !p.Applied(j.RF.Base) {
					t.Fatal("expected post-SET verification")
				}
				observed = true
				// Match TestServingReboundDisplacement in internal/qmibands: the second GET
				// observes a different occupied key, then the competing writer sets the old target.
				other := j.RF.Base
				other.NRKeys[j.RF.Client-1] = strings.Repeat("a", 64)
				return qmibands.ControlResult{State: qmibands.Ambiguous, Snapshot: &other}
			}
			return r.run(ctx, j)
		}
		status := lockPost(t, h, guidedBody(o, v, "nr_channel", true), 409)
		if !observed || len(r.writes) != 1 || status.State != "conflict" || c.trial != nil {
			t.Fatalf("post-SET rebound received, CLEAR dispatched again: writes=%v state=%s", r.writes, status.State)
		}
	})
}

func TestRadioModemReadbackMatrix(t *testing.T) {
	for _, pair := range []string{"empty+receipt", "receipt+empty", "invalid+empty", "empty+invalid", "empty+empty", "receipt+receipt", "empty+changed-DMS", "changed-DMS+empty", "changed-DMS+changed-DMS", "explicit-changed-DMS"} {
		t.Run(pair, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := receiptRig(t)
				if pair == "explicit-changed-DMS" {
					r = testModem(t)
				}
				s, _ := guidedTrial(t, r, "nr_channel")
				c := s.radioTrial
				checks := 0
				c.modem.run = func(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
					out := r.run(ctx, j)
					if j.Op == "probe" && len(r.writes) == 2 {
						checks++
						current := *out.Snapshot
						current.NRAckOnly[0] = false
						current.NRKeys[0] = "empty"
						switch {
						case pair == "invalid+empty" && checks == 1 || pair == "empty+invalid" && checks == 2:
							current.NRKeys[0] = "unknown"
						case pair == "receipt+empty" && checks == 1 || pair == "empty+receipt" && checks == 2 || pair == "receipt+receipt":
							current.NRKeys[0] = "unknown"
							current.NRAckOnly[0] = true
						case pair == "changed-DMS+empty" && checks == 1 || pair == "empty+changed-DMS" && checks == 2 || pair == "changed-DMS+changed-DMS" || pair == "explicit-changed-DMS":
							current.NR = []int{20, 41, 77, 78}
						}
						out.Snapshot = &current
						if !out.Valid() {
							t.Fatal("invalid private worker fixture")
						}
					}
					return out
				}
				v := c.restoreLock(true)
				switch pair {
				case "empty+empty":
					if v.State != "restored" || c.trial != nil {
						t.Fatal(v.State)
					}
				case "receipt+receipt":
					if v.State != "unconfirmed" || c.trial != nil || c.notice == nil {
						t.Fatal(v.State)
					}
				default:
					if v.State != "recovering" || c.trial == nil || !c.ownsRecord() {
						t.Fatalf("retired on incompatible evidence: state=%q recordGone=%t detail=%q", v.State, c.trial == nil, v.Detail)
					}
				}
				if len(r.writes) != 2 {
					t.Fatal(r.writes)
				}
			})
		})
	}
}
