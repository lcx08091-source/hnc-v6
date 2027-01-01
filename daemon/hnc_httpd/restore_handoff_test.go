//go:build linux || android

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRestoreHandoff(t *testing.T) {
	for _, tc := range []string{"interrupted", "linked", "linked-retry", "separate", "linked-newer", "suppressed", "changed", "malformed", "newer", "retry-newer", "working-symlink", "rate-close"} {
		t.Run(tc, func(t *testing.T) {
			dir := hnc07Env(t, true, "100mbit", "50mbit")
			s := newServer(dir)
			k := newHNC07Kernel()
			hnc07Install(t, k)
			a := s.shaperArbiter()
			hnc07HookArbiter(a, k, nil)
			before := k.writeCount()
			pending := restoreMarkerPath(dir, restoreDoneMarkerName)
			working := restoreMarkerPath(dir, restoreWorkingName)
			if err := writeRestoreDoneMarker(dir, hnc07Iface, hnc07Down, 0); err != nil {
				t.Fatal(err)
			}
			// 重排已创建 done，但进程还没来得及删除 working。
			if strings.HasPrefix(tc, "linked") {
				if err := os.Link(pending, working); err != nil {
					t.Fatal(err)
				}
			}
			switch tc {
			case "interrupted":
				if err := os.Rename(pending, working); err != nil {
					t.Fatal(err)
				}
			case "separate":
				writeFileT(t, working, "iface=ap9 ifindex=49 attempt=1")
			case "linked-retry":
				k.resolveErr[hnc07Iface] = errors.New("transient")
			case "suppressed":
				writeFileT(t, restoreMarkerPath(dir, "cleanup_rules.marker"), fmt.Sprint(time.Now().Unix()))
			case "changed":
				writeFileT(t, restoreMarkerPath(dir, "hnc_state"), "ACTIVE:ap0\n")
			case "malformed":
				writeFileT(t, pending, "iface=wlan2 ifindex=bad attempt=-5")
			case "newer", "retry-newer", "linked-newer":
				old := getDPTierHooks().ifaceIndex
				once := false
				withMockDPTierHooks(t, func(h *dpTierHooks) {
					h.ifaceIndex = func(name string) (int, error) {
						if !once {
							once = true
							if err := writeRestoreDoneMarker(dir, "ap9", 49, 0); err != nil {
								t.Fatal(err)
							}
						}
						if tc == "retry-newer" {
							return 0, errors.New("transient")
						}
						return old(name)
					}
				})
			case "working-symlink":
				if err := os.Rename(pending, pending+".real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(pending+".real", pending); err != nil {
					t.Fatal(err)
				}
			case "rate-close":
				k.put(hnc07Down, 1, DefaultHTBRootRateBps*95/100)
				if err, na := verifyRootShaperReadback(hnc07Iface, hnc07Down, ArbiterSnapshot{}); err == nil || na {
					t.Fatalf("residual cap passed readback err=%v na=%v", err, na)
				}
				return
			}
			s.consumeRestoreDoneOnce()
			switch tc {
			case "linked-retry":
				raw, err := os.ReadFile(pending)
				iface, idx, attempt := parseRestoreMarker(raw)
				if err != nil || iface != hnc07Iface || idx != hnc07Down || attempt != 1 {
					t.Fatalf("重试次数没有推进 %q %v", raw, err)
				}
			case "interrupted", "linked", "separate":
				if k.writeCount() <= before || k.rate(hnc07Down, 1) != kbpsToBytesPerSec(100000) {
					t.Fatalf("interrupted restore lost, rate=%d writes=%d", k.rate(hnc07Down, 1), k.writeCount()-before)
				}
				if _, err := os.Lstat(working); !os.IsNotExist(err) {
					t.Fatalf("stale working: %v", err)
				}
				after := k.writeCount()
				s.consumeRestoreDoneOnce()
				if after != k.writeCount() {
					t.Fatal("duplicate restore")
				}
			case "newer", "retry-newer", "linked-newer":
				raw, err := os.ReadFile(pending)
				if err != nil || !strings.HasPrefix(string(raw), "iface=ap9 ifindex=49 attempt=0 ") {
					t.Fatalf("newer marker replaced %q %v", raw, err)
				}
			default:
				if k.writeCount() != before {
					t.Fatalf("unexpected kernel writes %d", k.writeCount()-before)
				}
				if tc == "suppressed" {
					if _, err := os.Stat(pending); err != nil {
						t.Fatal("suppression discarded pending restore", err)
					}
				}
			}
		})
	}
}

func TestRestoreRepairPartial(t *testing.T) {
	for _, fault := range []string{"offload", "unsupported", "failed-finalize"} {
		t.Run(fault, func(t *testing.T) {
			dir := hnc07Env(t, true, "100mbit", "50mbit")
			k := newHNC07Kernel()
			hnc07Install(t, k)
			s := newServer(dir)
			var fail error
			rc, offload := 0, 0
			switch fault {
			case "offload":
				offload = 12
			case "unsupported":
				rc = 8
			case "failed-finalize":
				fail = errors.New("restore rejected")
			}
			hnc07HookArbiter(s.shaperArbiter(), k, fail)
			hnc07FakeTCManager(t, dir, rc)
			if err := os.WriteFile(filepath.Join(dir, "bin", "hnc_offload_guard.sh"), []byte(repairGuardReceipt620(hnc07Down)+fmt.Sprintf("exit %d\n", offload)), 0755); err != nil {
				t.Fatal(err)
			}
			resp, handled := dispatchDataplaneVerifyAction(s, "dataplane_verify_run", map[string]string{"resync": "1"})
			if !handled || resp.OK || resp.Status != actionStatusPartial {
				t.Fatalf("partial result missing: %+v", resp)
			}
			if fault == "offload" && !strings.Contains(resp.Detail, "offload") {
				t.Fatal("offload failure hidden", resp.Detail)
			}
			if fault == "failed-finalize" {
				if _, err := os.Stat(restoreMarkerPath(dir, "tc_restore_pending")); err != nil {
					t.Fatal("missing repair", err)
				}
			} else if k.rate(hnc07Down, 1) != kbpsToBytesPerSec(100000) {
				t.Fatal("dynamic replay skipped")
			}
		})
	}
}
