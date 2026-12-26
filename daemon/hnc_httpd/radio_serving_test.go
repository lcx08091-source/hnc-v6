package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"hnc_httpd/internal/qmibands"
)

func receiptRig(t *testing.T) *lockRig {
	r := testModem(t)
	r.now.NRKeys[0], r.now.NRAckOnly[0] = "unknown", true
	r.stock = r.now
	return r
}

func readServingBody(o radioLockStatus) string {
	return fmt.Sprintf(`{"op":"serving","slot":%d,"token":%q}`, o.Slot, o.Token)
}

func guidedBody(o, v radioLockStatus, family string, accept bool) string {
	params := fmt.Sprintf(`"family":%q,"sample":%q`, family, v.Sample)
	if accept {
		params += `,"accept_unknown":true`
	}
	return lockBody(o, params)
}

func guidedTrial(t *testing.T, r *lockRig, family string) (*server, radioLockStatus) {
	t.Helper()
	s := r.server()
	h := http.HandlerFunc(s.apiRadioLock)
	o := probeRig(t, h, 2, "qmi")
	receipt := r.stock.NRAckOnly[0] && family != "lte_pci"
	if !o.CanMeasure || o.ReceiptOnly != r.stock.NRAckOnly[0] || r.servingReads != 0 {
		t.Fatal("incorrect capabilities or unrequested measurement", o)
	}
	v := lockPost(t, h, readServingBody(o), 200)
	if v.State != "measured" || len(v.Sample) != 32 || v.Sample == o.Token || v.Seconds != 30 || v.ReceiptOnly != receipt ||
		(v.RAT == "nr") != (family != "lte_pci") || v.Token != "" || len(r.writes) > 0 {
		t.Fatal("invalid sample grant", v)
	}
	review := strings.Replace(guidedBody(o, v, family, false), `"apply"`, `"review"`, 1)
	if q := lockPost(t, h, review, 200); q.State != "reviewed" || r.servingReads != 1 || len(r.writes) != 0 || s.radioTrial.trial != nil {
		t.Fatal("review action was not local")
	}
	body := guidedBody(o, v, family, receipt)
	applied := lockPost(t, h, body, 200)
	if applied.State != "trial" || applied.CanExtend == receipt || !applied.ServiceMatch || applied.ReceiptOnly != receipt ||
		applied.Seconds < 59 || applied.Seconds > 60 || r.servingReads != 3 || len(r.phone.writes) > 0 ||
		!slices.Equal(r.writes, []string{"apply:" + family + ":1"}) {
		t.Fatal("trial not independently matched", applied, r.writes)
	}
	data, err := os.ReadFile(s.radioTrial.path())
	if err != nil || !s.radioTrial.ownsRecord() {
		t.Fatal("missing journal", err)
	}
	for _, field := range []string{v.Sample, "630048", "1789,", "Source74", "Target", `"PCI"`, `"SCS"`, `"Band"`, `"Channel"`} {
		if strings.Contains(string(data), field) {
			t.Fatal("raw sample in journal", field)
		}
	}
	lockPost(t, h, body, 409)
	return s, applied
}

func TestRadioServingPolicyAndRelease(t *testing.T) {
	for _, scenario := range []string{"nr_channel", "nr_pci", "lte_pci", "restart", "offline", "disconnect", "expiry", "explicit_empty", "typed_after", "lost_clear", "unknown_before_clear", "late_reply", "call", "switch_card", "other_writer"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := receiptRig(t)
				family := "nr_channel"
				switch scenario {
				case "nr_pci":
					family = "nr_pci"
				case "lte_pci":
					family = "lte_pci"
					r.servingRAT = "LTE"
				case "explicit_empty":
					r = testModem(t)
				}
				s, v := guidedTrial(t, r, family)
				c := s.radioTrial
				h := http.HandlerFunc(s.apiRadioLock)
				// Losing location after applying must never block recovery.
				r.rfGuard = "LOCATION_OFF"
				if v.ReceiptOnly {
					no := lockPost(t, h, lockAction(v, "extend"), 409)
					if no.State != "trial" || no.CanExtend || len(r.writes) != 1 {
						t.Fatal("extended unsafe lock", no)
					}
				}
				switch scenario {
				case "restart", "offline":
					c = newRadioTrialController(c.dir)
					s.radioTrial = c
					r.install(s)
					if !c.ownsRecord() || c.loadFailed {
						t.Fatal("recovery journal not reloadable")
					}
					if scenario == "offline" {
						if recoverCardOffline(c) == nil {
							t.Fatal("bare receipts reported to maintenance as verified")
						}
					} else {
						c.monitorLock()
					}
				case "expiry":
					time.Sleep(time.Minute)
					c.monitorLock()
				case "disconnect":
					r.phone.links[1] = "DOWN"
					c.monitorLock()
					time.Sleep(14 * time.Second)
					c.monitorLock()
					if c.trial == nil || len(r.writes) != 1 {
						t.Fatal("short disconnect broke trial")
					}
					time.Sleep(time.Second)
					c.monitorLock()
				case "call", "switch_card", "other_writer", "unknown_before_clear":
					switch scenario {
					case "call":
						r.phone.guard = "CALL"
					case "switch_card":
						r.phone.ids[1] = strings.Repeat("e", 64)
					case "other_writer":
						r.now.NRKeys[0] = strings.Repeat("d", 64)
					case "unknown_before_clear":
						r.now = r.stock
					}
					result := lockPost(t, h, lockAction(v, "restore"), 409)
					if result.State != "recovering" || len(r.writes) != 1 || !c.ownsRecord() {
						t.Fatal("unauthorized CLEAR or lost recovery", result)
					}
					return
				case "explicit_empty", "lte_pci":
					result := lockPost(t, h, lockAction(v, "restore"), 200)
					if result.State != "restored" || !r.stock.Same(r.now) || len(r.writes) != 2 || c.trial != nil {
						t.Fatal("explicit baseline not restored", result)
					}
					return
				case "typed_after":
					c.modem.run = func(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
						out := r.run(ctx, j)
						if j.Op == "restore" {
							r.now.NRKeys[0], r.now.NRAckOnly[0] = "empty", false
						}
						return out
					}
					result := lockPost(t, h, lockAction(v, "restore"), 200)
					if result.State != "restored" || !strings.Contains(result.Detail, "空锁") || c.trial != nil {
						t.Fatal(result)
					}
					return
				case "lost_clear":
					r.dropAck = true
					result := lockPost(t, h, lockAction(v, "restore"), 409)
					if result.State != "recovering" || !c.ownsRecord() || len(r.writes) != 2 || c.trial.Modem.ClearAck {
						t.Fatal("lost ACK misreported")
					}
					c.monitorLock()
					if len(r.writes) != 2 || !c.ownsRecord() {
						t.Fatal("blind second CLEAR")
					}
					return
				case "late_reply":
					// Interrupt post-CLEAR readback. Persist proof of the
					// acknowledged withdrawal before the first new GET.
					c.modem.run = func(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
						if j.Op == "probe" && len(r.writes) == 2 {
							return qmibands.ControlResult{State: qmibands.Timeout}
						}
						return r.run(ctx, j)
					}
					if lockPost(t, h, lockAction(v, "restore"), 409).State != "recovering" || !c.ownsRecord() || !c.trial.Modem.ClearAck {
						t.Fatal("lost withdrawal proof")
					}
					c = newRadioTrialController(c.dir)
					s.radioTrial = c
					r.install(s)
					c.monitorLock()
				default:
					lockPost(t, h, lockAction(v, "restore"), 409)
				}
				last := lockPost(t, h, `{"op":"state"}`, 200)
				if last.State != "unconfirmed" || last.Token != "" || !strings.Contains(last.Detail, "无法确认") ||
					c.trial != nil || !r.stock.Same(r.now) || r.servingReads != 3 ||
					!slices.Equal(r.writes, []string{"apply:" + family + ":1", "restore:" + family + ":1"}) {
					t.Fatal("receipt-only withdrawal reported incorrectly", last, r.writes)
				}
				lockPost(t, h, lockAction(v, "restore"), 409)
			})
		})
	}
}

func TestRadioServingRequiresFreshConsentAndEvidence(t *testing.T) {
	for _, scenario := range []string{"no_consent", "unexpected_consent", "unknown", "wrong_slot", "bad_sample", "expiry", "expired_offer", "old_sample", "mixed", "manual_bypass", "direct", "location", "offline", "hand_over", "stale_data", "denied", "status", "missing", "other", "location_changed", "wrong_family", "changed_after", "rejected", "no_field", "rejected_external", "late_set", "bad_baseline", "stale_restore"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := receiptRig(t)
				if scenario == "unexpected_consent" {
					r = testModem(t)
				}
				if scenario == "unknown" {
					r.now.NRAckOnly[0] = false
				}
				s := r.server()
				c := s.radioTrial
				h := http.HandlerFunc(s.apiRadioLock)
				o := probeRig(t, h, 2, "qmi")
				first := readServingBody(o)
				notice := func(code int) {
					v := lockPost(t, h, first, code)
					if v.Sample != "" || len(r.writes) != 0 {
						t.Fatal("unverified measurement")
					}
				}
				switch scenario {
				case "location":
					r.rfGuard = "LOCATION_OFF"
					notice(409)
					return
				case "offline":
					r.phone.links[1] = "DOWN"
					notice(409)
					return
				case "missing":
					r.servingRAT = "NA"
					notice(409)
					return
				case "other":
					r.servingRAT = "OTHER"
					notice(409)
					return
				case "denied":
					r.rfGuard = "DENIED"
					notice(409)
					return
				case "status":
					r.servingWhy = "status"
					notice(409)
					return
				case "wrong_slot":
					first = strings.Replace(first, `"slot":2`, `"slot":1`, 1)
					notice(409)
					return
				case "unknown":
					if o.ReceiptOnly || o.Options.NRCell {
						t.Fatal("unknown escalated to receipt")
					}
					notice(409)
					return
				case "bad_baseline":
					r.now.UIM = [2]int{1, 2}
					notice(409)
					return
				}
				v := lockPost(t, h, first, 200)
				body := guidedBody(o, v, "nr_channel", scenario != "no_consent")
				code := 409
				switch scenario {
				case "direct":
					body = lockBody(o, `"family":"nr_pci","band":78,"channel":630048,"pci":989,"scs":30`)
				case "manual_bypass":
					body = lockBody(o, `"family":"nr_pci","band":78,"channel":630048,"pci":989,"scs":30,"accept_unknown":true`)
					code = 400
				case "old_sample":
					time.Sleep(4 * time.Second)
					lockPost(t, h, first, 200)
				case "mixed":
					body = strings.TrimSuffix(body, "}") + `,"band":78}`
					code = 400
				case "wrong_family":
					body = guidedBody(o, v, "lte_pci", false)
				case "bad_sample":
					body = strings.Replace(body, v.Sample, strings.Repeat("f", 32), 1)
				case "expiry":
					time.Sleep(31 * time.Second)
				case "expired_offer":
					time.Sleep(121 * time.Second)
				case "stale_data":
					r.phone.role = "1 1"
				case "hand_over", "changed_after":
					r.onServing = func(n int, cell *qmibands.ServingCell) {
						if n == 2 && scenario == "hand_over" || n == 3 && scenario == "changed_after" {
							cell.Target.PCI++
						}
					}
				case "location_changed":
					r.rfGuard = "LOCATION_OFF"
				case "rejected", "rejected_external":
					r.reject = true
					c.modem.run = func(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
						out := r.run(ctx, j)
						if j.Op == "apply" && scenario == "rejected_external" {
							r.now.NRKeys[0], r.now.NRAckOnly[0] = j.Plan.Key, false
						}
						return out
					}
				case "no_field":
					r.ignore = true
				case "late_set", "stale_restore":
					mask := false
					c.modem.run = func(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
						if j.Op == "probe" && scenario == "late_set" && len(r.writes) == 1 && !mask {
							mask = true
							return qmibands.ControlResult{State: qmibands.Observed, Snapshot: &r.stock}
						}
						return r.run(ctx, j)
					}
					applied := lockPost(t, h, body, 200)
					if scenario == "late_set" {
						if !mask || !applied.ServiceMatch || len(r.writes) != 1 {
							t.Fatal("missing publication delay handling")
						}
						return
					}
					c.modem.run = func(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
						if j.Op == "probe" && len(r.writes) == 2 {
							if mask {
								r.now.NRKeys[0], r.now.NRAckOnly[0] = strings.Repeat("d", 64), false
							}
							mask = true
						}
						return r.run(ctx, j)
					}
					result := lockPost(t, h, lockAction(applied, "restore"), 409)
					if result.State != "recovering" || !c.ownsRecord() || len(r.writes) != 2 {
						t.Fatal("retired record on one stale GET", result)
					}
					return
				}
				result := lockPost(t, h, body, code)
				switch scenario {
				case "changed_after":
					if !r.stock.Same(r.now) || len(r.writes) != 2 || c.trial != nil || result.State != "unconfirmed" {
						t.Fatal("handover did not withdraw", result)
					}
				case "rejected", "rejected_external":
					if result.State != "conflict" || c.trial != nil || len(r.writes) != 1 {
						t.Fatal("assumed ownership after refusal")
					}
				case "no_field":
					if result.State != "recovering" || len(r.writes) != 1 || !c.ownsRecord() {
						t.Fatal("unknown GET treated as restoration")
					}
					time.Sleep(time.Minute)
					c.monitorLock()
					if !c.ownsRecord() || len(r.writes) != 1 {
						t.Fatal("blind CLEAR after timeout")
					}
				default:
					if len(r.writes) != 0 || c.trial != nil {
						t.Fatal("unexpected SET", result)
					}
				}
			})
		})
	}
}
