//go:build linux || android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQuickHealthPartial620(t *testing.T) {
	for _, tc := range []struct {
		name, rows, reason    string
		pending, partial, cap bool
	}{
		{"capacity", "wlan2 0 ipv6_capacity\n", "tc_ipv6_capacity", false, true, true},
		{"downstream", "wlan2 9 down_only\n", "tc_restore_partial", false, true, false},
		{"mixed", "ap0 0 ipv6_capacity\nwlan2 9 egress_only\n", "tc_restore_partial", false, true, false},
		{"paired", "wlan2 9 unsupported\nwlan2 0 ipv6_capacity\n", "tc_ipv6_capacity", false, true, true},
		{"stale", "ap0 0 ipv6_capacity\n", "", false, false, false},
		{"retry", "wlan2 0 ipv6_capacity\n", "tc_restore_pending", true, true, true},
		{"malformed", "broken\n", "rules_unavailable", false, false, false},
		{"symlink", "wlan2 0 ipv6_capacity\n", "rules_unavailable", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := setupQuickHealthTestDir(t)
			run := filepath.Join(dir, "run")
			writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:wlan2")
			path := filepath.Join(run, "tc_restore_partial")
			if tc.name == "symlink" {
				writeFileT(t, path+".other", tc.rows)
				if err := os.Symlink(path+".other", path); err != nil {
					t.Fatal(err)
				}
			} else {
				writeFileT(t, path, tc.rows)
			}
			if tc.pending {
				writeFileT(t, filepath.Join(run, "tc_restore_pending.working"), "limit\n")
			}
			card := (&server{}).evalShapingOffloadCard(dir, true)
			if card.Metrics["restore_pending"] != tc.pending || card.Metrics["restore_partial"] != tc.partial || card.Metrics["ipv6_capacity"] != tc.cap ||
				tc.reason != "" && (card.ReasonCode != tc.reason || card.Status != qhStatusWarn) {
				t.Fatalf("reason=%s, metrics=%v", card.ReasonCode, card.Metrics)
			}
			if tc.partial && !tc.pending && (card.FixAction != "" || tc.cap && !strings.Contains(card.Verdict, "IPv6")) {
				t.Fatalf("false retry or missing explanation: %+v", card)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			card = (&server{}).evalShapingOffloadCard(dir, true)
			if card.Metrics["restore_partial"] != false || card.Metrics["restore_pending"] != tc.pending || card.Metrics["ipv6_capacity"] != false {
				t.Fatal(card)
			}
		})
	}
}

// 已完成静态部分重放时，护航也仅支持下行不应额外请求全量重建。
// 仍要求非能力型硬失败留下恢复标记。
func TestManualRepairPartial620(t *testing.T) {
	for _, hard := range []bool{false, true} {
		name := "downOnly"
		if hard {
			name = "failed"
		}
		t.Run(name, func(t *testing.T) {
			s, _ := repairEnv620(t, "exit 0", "exit 8")
			e := s.v6State().express
			t.Cleanup(func() { e.WaitDataplaneIdle(); v6Registry.Delete(s) })
			e.activityHook = func() (<-chan struct{}, Activity) {
				return nil, Activity{Known: true, HotspotActive: true, HotspotIface: hnc07Iface}
			}
			e.signalHook = func(time.Time) []VectorExpressDeviceSignal { return expressSignal620() }
			e.mangleApplyFn = func(bool, string) error { return nil }
			e.nativeApplyFn = func(string, bool, uint32, int) error { return errExpressDownOnly }
			e.fallbackCmdFn = func(string, string, ...string) (int, string) { return 14, "" }
			e.Step(time.Now(), expressSignal620())
			e.WaitDataplaneIdle()
			snap := e.summary()
			if snap["dataplane_mode"] != "down_only" {
				t.Fatalf("initial state: %v", snap)
			}
			if hard {
				e.nativeApplyFn = func(string, bool, uint32, int) error { return errors.New("not applied") }
			}
			resp := repairCurrentDataplane(s, "")
			if resp.OK || resp.Status != actionStatusPartial || !strings.Contains(resp.Detail, "rc=8") || (!hard && !strings.Contains(resp.Detail, errExpressDownOnly.Error())) {
				t.Fatalf("partial not reported: %+v", resp)
			}
			if _, err := os.Stat(filepath.Join(s.hncDir, "run", "tc_restore_pending")); hard && err != nil || !hard && !os.IsNotExist(err) {
				t.Errorf("hard=%v pending stat=%v result=%+v", hard, err, resp)
			}
		})
	}
}

func TestManualRepairPartial620Capacity(t *testing.T) {
	s, _ := repairEnv620(t, "exit 0", "echo 'wlan2 0 ipv6_capacity' > \"$HNC_DIR/run/tc_restore_partial\"\nexit 8")
	resp := repairCurrentDataplane(s, "")
	if resp.OK || resp.Status != actionStatusPartial || !strings.Contains(resp.Detail, "IPv6") {
		t.Fatalf("capacity not explained: %+v", resp)
	}
	if _, err := os.Stat(filepath.Join(s.hncDir, "run", "tc_restore_pending")); !os.IsNotExist(err) {
		t.Fatalf("retry after known capacity limit: %v", err)
	}
	card := s.evalShapingOffloadCard(s.hncDir, true)
	if card.ReasonCode != "tc_ipv6_capacity" || card.Metrics["restore_pending"] != false || card.FixAction != "" {
		t.Fatal(card)
	}
}
