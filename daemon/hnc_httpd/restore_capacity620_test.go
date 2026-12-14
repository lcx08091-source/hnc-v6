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

func TestQuickHealthPartial620NativeSync(t *testing.T) {
	const other = "ap0 0 ipv6_capacity\nwlan2 9 down_only\n"
	const row = "wlan2 0 ipv6_capacity\n"
	partial := map[string]V6NativeIPv6Partial{"02:00:00:00:00:12": {OverCapacity: 1}}
	for _, tc := range []struct {
		name, old, want string
		over, fail      bool
	}{
		{"overflow", other, other + row, true, false},
		{"recovered", other + row, other, false, false},
		{"last", row, "", false, false},
		{"unchanged", row, row, true, false},
		{"changed_index", other, other, true, true},
		{"hotspot_switch", row, row, false, true},
		{"lost_lease", other, other, true, true},
		{"concurrent_marker", other, "wlan2 7 unsupported\n", true, true},
		{"losing_deletion", row, "ap1 0 ipv6_capacity\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := setupQuickHealthTestDir(t)
			path := filepath.Join(dir, "run", "tc_restore_partial")
			writeFileT(t, path, tc.old)
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			active := "ACTIVE:wlan2"
			if tc.name == "hotspot_switch" {
				active = "ACTIVE:ap0"
			}
			writeFileT(t, filepath.Join(dir, "run", "hnc_state"), active)
			resolve := v6ResolveIfaceIndexFn
			t.Cleanup(func() { v6ResolveIfaceIndexFn = resolve })
			lost := false
			v6ResolveIfaceIndexFn = func(name string) (int, error) {
				if name != "wlan2" {
					t.Fatal(name)
				}
				switch tc.name {
				case "changed_index":
					return 51, nil
				case "lost_lease":
					lost = true
				case "concurrent_marker", "losing_deletion":
					writeFileT(t, path, tc.want)
				}
				return 50, nil
			}
			var issues map[string]V6NativeIPv6Partial
			if tc.over {
				issues = partial
			}
			err = syncNativeIPv6Capacity(dir, "wlan2", 50, issues, func() bool { return !lost })
			if (err != nil) != tc.fail {
				t.Errorf("err=%v expected failure=%v", err, tc.fail)
			}
			b, err := os.ReadFile(path)
			if tc.want == "" && !os.IsNotExist(err) || tc.want != "" && err != nil || string(b) != tc.want {
				t.Errorf("content %q err=%v", b, err)
			}
			if tc.name == "unchanged" {
				if now, e := os.Stat(path); e != nil || !os.SameFile(before, now) {
					t.Fatalf("rewrote identical status: %v", e)
				}
			}
			if !tc.fail {
				card := (&server{}).evalShapingOffloadCard(dir, true)
				if card.Metrics["ipv6_capacity"] != tc.over || card.Metrics["restore_pending"] != false {
					t.Fatal(card)
				}
			}
		})
	}
}
