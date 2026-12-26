package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"

	"hnc_httpd/internal/qmibands"
)

func TestRadioSelectionReplay(t *testing.T) {
	for _, tc := range []struct{ name, table, blocked string }{
		{"wide", "RANGE_WIDE", "8 个频段"},
		{"missing_2g", "2:1,8:-;3:1,3:-;6:41,78:-", "其他已允许"},
		{"missing_3g", "1:1,2:-;3:1,3:-;6:41,78:-", "其他已允许"},
		{"missing_4g", "6:41,78:-", "其他已允许"},
		{"missing_5g", "3:1,3,41:-", "其他已允许"},
		{"geran12", "1:8,12:-;2:1,8:-;3:1,3:-;6:41,78:-", "2G"},
		{"single", "1:8,9:-;2:1:-;3:3:-;6:41,78:-", ""},
		{"mediatek", "3:3:-", ""},
		{"rejected", stockRanges, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := testModem(t)
				r.ranges[1] = tc.table
				s := r.server()
				h := http.HandlerFunc(s.apiRadioLock)
				c := s.radioTrial
				if tc.name == "mediatek" {
					c.run = func(_ context.Context, _ string, a ...string) (string, error) {
						if a[0] == "ro.soc.manufacturer" {
							return "MediaTek", nil
						}
						return "mt6989", nil
					}
				}
				c.bridge = func(ctx context.Context, line string) string {
					if tc.name == "wide" && strings.HasPrefix(line, "RANGES ") {
						return "RANGE_WIDE"
					}
					if tc.name == "rejected" && strings.HasPrefix(line, "RANGE_SET ") {
						// Another writer chose exactly the same table just as
						// the HAL sent us a definitive negative callback.
						r.ranges[1] = strings.Fields(line)[4]
						return "REJECTED"
					}
					return r.bridge(ctx, line)
				}
				if tc.blocked != "" {
					v := lockPost(t, h, `{"op":"probe","backend":"android","slot":2}`, 200)
					if v.State != "unavailable" || !strings.Contains(v.Detail, tc.blocked) || v.Token != "" || c.modem.offer.token != "" || len(r.writes) != 0 {
						t.Fatal(v)
					}
					return
				}
				o := probeRig(t, h, 2, "android")
				req := lockBody(o, `"family":"lte_channel","band":3,"channel":1789`)
				if tc.name == "rejected" {
					result := lockPost(t, h, req, 409)
					if result.State != "conflict" || c.trial != nil || len(r.writes) != 0 || !strings.Contains(result.Detail, "变化") || !strings.Contains(r.ranges[1], "3:3:1789") {
						t.Fatal("restored external table", result)
					}
					return
				}
				v := lockPost(t, h, req, 200)
				if v.ServiceMatch || r.ranges[1] != strings.Replace(tc.table, "3:3:-", "3:3:1789", 1) || r.ranges[0] != stockRanges {
					t.Fatal("incorrect EARFCN selection", v)
				}
				if lockPost(t, h, lockAction(v, "restore"), 200).State != "restored" || r.ranges[1] != tc.table {
					t.Fatal("incomplete restore")
				}
			})
		})
	}
}

// A different application can install multiple EARFCNs on a single band.
// The Java reader returns that whole, stable table even though HNC cannot
// offer it as a baseline or choose it as a trial.
func TestRadioRangeMultiChannelReplacement(t *testing.T) {
	for _, when := range []string{"before_restore", "after_restore"} {
		t.Run(when, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, s, _ := trialLockRig(t, "android")
				c := s.radioTrial
				target := r.ranges[1]
				other := strings.Replace(target, "3:1:0;", "3:1:0,1,2;", 1)
				if other == target {
					t.Fatal("expected B1 EARFCN 0 trial")
				}
				writes := 1
				if when == "before_restore" {
					r.ranges[1] = other
				} else {
					writes++
					c.bridge = func(ctx context.Context, line string) string {
						if strings.HasPrefix(line, "CHECK_RANGES ") && len(r.writes) == writes {
							r.ranges[1] = other
						}
						return r.bridge(ctx, line)
					}
				}
				if c.restoreLock(true).State != "recovering" || len(r.writes) != writes || !c.ownsRecord() || r.ranges[1] != other {
					t.Fatal("unexpected write or missing recovery record")
				}
				// The other application now selects the old trial target.
				r.ranges[1] = target
				s.radioTrial = newRadioTrialController(c.dir)
				r.install(s)
				s.radioTrial.monitorLock()
				if len(r.writes) != writes || r.ranges[1] != target || s.radioTrial.trial != nil || s.radioTrial.lockStatus().State != "conflict" {
					t.Fatal("reacquired a replaced selection after restart", r.writes)
				}
			})
		})
	}
}

func TestRadioRangeRecoveryChannelEvidence(t *testing.T) {
	const full = "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31"
	for _, tc := range []struct {
		name, raw string
		valid     bool
	}{
		{"lte", "3:1:0,1,2", true},
		{"max", "3:1:" + full, true},
		{"nr", "6:78:630048,630049", true},
		{"oversize", "3:1:" + full + ",32", false},
		{"duplicate", "3:1:0,1,1", false},
		{"unsorted", "3:1:1,0", false},
		{"empty", "3:1:0,,1", false},
		{"noncanonical", "3:1:0,01", false},
		{"negative", "3:1:-1,0", false},
		{"wrong_band", "3:1:0,600", false},
		{"invalid_nr", "6:78:630048,733333", false},
		{"unknown_band", "3:256:0,1", false},
		{"mixed_bands", "3:1,3:0,1", false},
		{"mixed_rats", "3:1:0,1;6:78:630048", false},
		{"legacy", "1:1:0,1", false},
		{"bad_peer", "3:1:0,1;6:78,78:-", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := radioTrialController{bridge: func(context.Context, string) string { return "RANGES " + tc.raw }}
			id := strings.Repeat("a", 64)
			if _, ok := parseRanges(tc.raw, true); ok {
				t.Fatal("channel list became a baseline")
			}
			if raw, why := c.getRanges(t.Context(), 1, id, false); raw != "" || why == "" {
				t.Fatal("expanded the initial selection read")
			}
			raw, why := c.getRanges(t.Context(), 1, id, true)
			if tc.valid && (raw != tc.raw || why != "") || !tc.valid && (raw != "" || why == "") {
				t.Fatal("wrong recovery evidence classification")
			}
		})
	}
}

func TestRadioServingWorkerAuthorization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := receiptRig(t)
		s := r.server()
		c := s.radioTrial
		h := http.HandlerFunc(s.apiRadioLock)
		ctx := t.Context()
		o := probeRig(t, h, 2, "qmi")
		q := &qmibands.RFQuery{Base: r.now, Client: 1}
		if !c.canReadServing(ctx, q) {
			t.Fatal("active card not recognized")
		}
		q.Client = 2
		if c.canReadServing(ctx, q) {
			t.Fatal("non-data card accepted")
		}
		q.Client = 1
		v := lockPost(t, h, readServingBody(o), 200)
		var pre, post, sent, undo int
		c.modem.run = func(ctx context.Context, j qmibands.ControlJob) qmibands.ControlResult {
			// The subprocess reopens the ledger, it does not inherit
			// pending memory or allow a stale location verdict.
			fresh := newRadioTrialController(c.dir)
			fresh.bridge = r.bridge
			switch j.Op {
			case "serving":
				if !fresh.canReadServing(ctx, j.RF) {
					t.Fatal("worker denied original route")
				}
				if fresh.trial != nil {
					post++
					if fresh.canReadServing(ctx, q) {
						t.Fatal("accepted stale pre-write snapshot")
					}
				} else {
					pre++
				}
			case "apply":
				sent++
				if !fresh.workerOwns(ctx, j) || j.Target.PCI != -1 || j.Source74 == nil || j.Source74.PCI != 989 {
					t.Fatal("worker missing live recheck")
				}
				no := j
				no.Source74 = nil
				no.Basis74 = ""
				if fresh.workerOwns(ctx, no) {
					t.Fatal("live source bypass")
				}
				r.rfGuard = "LOCATION_OFF"
				if fresh.workerOwns(ctx, j) {
					t.Fatal("location recheck bypass")
				}
				r.rfGuard = ""
			case "restore":
				undo++
				if !fresh.workerOwns(ctx, j) || j.Source74 != nil || j.Target != nil || fresh.canReadServing(ctx, q) {
					t.Fatal("restore guard")
				}
			}
			return r.run(ctx, j)
		}
		trial := lockPost(t, h, guidedBody(o, v, "nr_channel", true), 200)
		r.rfGuard = "LOCATION_OFF"
		lockPost(t, h, lockAction(trial, "restore"), 409)
		if pre != 1 || post != 1 || sent != 1 || undo != 1 {
			t.Fatal("missing worker dispatch")
		}
	})
}
