//go:build linux || android

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const limitTestIPv6 = "2001:db8:1::5"

func TestLimitIFB620UnderLease(t *testing.T) {
	for _, mode := range []string{"pure-up", "dual", "shared-clear"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, minor := hnc08Env(t)
			mid, _ := midFromHTBClassMinor(minor)
			if mode == "shared-clear" {
				if err := rulesStore.SetDeviceField(dir, hnc08MAC, "sqm_enabled", true); err != nil {
					t.Fatal(err)
				}
			}
			nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{limitTestIPv6, limitTestIPv6, "fe80::1"} }
			sync := limitSyncV6Fn
			var calls int
			limitSyncV6Fn = func(d string, idx, m int, ips []string, up bool, guard func() error) error {
				if up {
					calls++
				} else if idx != hnc08Down || mode == "pure-up" {
					t.Fatalf("unexpected AP class %d", idx)
				}
				for _, path := range []string{filepath.Join(dir, "run", "tc_action.lock"), filepath.Join(dir, "run", "v6_sync.lock"), limitRepairPath(dir, mid)} {
					if _, err := os.Stat(path); err != nil {
						t.Fatalf("not under lease: %v", err)
					}
				}
				if d != dir || m != mid || up && idx != hnc08Up || !slices.Equal(ips, []string{limitTestIPv6}) {
					t.Fatalf("unexpected scope %d %d %v", idx, m, ips)
				}
				return sync(d, idx, m, ips, up, guard)
			}
			var r limitNativeResult
			if mode == "shared-clear" {
				r = tryNativeRuleClearEx(dir, hnc08MAC)
			} else {
				down := "10"
				if mode == "pure-up" {
					down = "0"
				}
				r = tryNativeRuleSetEx(dir, hnc08MAC, down, "5")
			}
			if !r.OK || !r.Verified || r.PendingRepair || calls != 1 || !slices.Equal(k.uplinkV6[minor], []string{limitTestIPv6}) {
				t.Fatalf("not applied under lock: %+v calls=%d", r, calls)
			}
			if mode != "pure-up" && !slices.Equal(k.downlinkV6[minor], []string{limitTestIPv6}) {
				t.Fatalf("deferred download selector %v", k.downlinkV6)
			}
			if mode == "shared-clear" && k.rates[hnc08Up][minor] != DefaultHTBRootRateBps {
				t.Fatal("shared IFB still limited")
			}
			if _, err := os.Stat(limitRepairPath(dir, mid)); !os.IsNotExist(err) {
				t.Fatal("stale repair record", err)
			}
		})
	}
}

// 删除过滤器后类尚被占用，原速率仍在。这时不能把丢失的源地址误判成已经补偿。
func TestLimitIFB620FailedDeleteMissingSelector(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	mid, _ := midFromHTBClassMinor(minor)
	k.delHook = func(_ int, c hnc08Call) error {
		if c.Ifidx == hnc08Up {
			delete(k.uplinkV4, minor)
			return errors.New("class busy after selector deletion")
		}
		return nil
	}
	r := tryNativeRuleClearEx(dir, hnc08MAC)
	if r.OK || !r.UpTouched {
		t.Fatal(r)
	}
	if k.uplinkV4[minor] != hnc08IP {
		if !r.PendingRepair || r.Verified || r.Compensated {
			t.Fatalf("lost IPv4 selector presented as restored: %+v", r)
		}
		if _, err := os.Stat(limitRepairPath(dir, mid)); err != nil {
			t.Fatal(err)
		}
	} else if !r.Verified || !r.Compensated || r.PendingRepair {
		t.Fatalf("restored selector not confirmed: %+v", r)
	}
}

func TestLimitIFB620GraceAndReassignment(t *testing.T) {
	for _, mode := range []string{"private-rotation", "reassigned", "ambiguous", "expired", "replaced-ap", "over-cap"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, minor := hnc08Env(t)
			mid, _ := midFromHTBClassMinor(minor)
			old, idx := "2001:db8:1::4", hnc08Down
			if mode == "replaced-ap" {
				idx++
			}
			seen := int64(bootUptime() / time.Second)
			t.Setenv("HNC_V6_GRACE", "300")
			t.Setenv("HNC_V6_MAX_ADDRS", "16")
			if mode == "expired" {
				t.Setenv("HNC_V6_GRACE", "0")
			}
			if err := writeNativeV6SyncSnapshot(dir, hnc08Iface, hnc08MAC, mid, true, []string{old}, seen, idx, hnc08Up); err != nil {
				t.Fatal(err)
			}
			k.uplinkV6[minor] = []string{old}
			installLimitIPv6Probe(t, func() map[string][]net.IP {
				dev := map[string][]net.IP{hnc08MAC: {net.ParseIP(limitTestIPv6)}}
				switch mode {
				case "reassigned", "ambiguous":
					dev["02:5a:00:00:00:79"] = []net.IP{net.ParseIP(old)}
					if mode == "ambiguous" {
						dev[hnc08MAC] = append(dev[hnc08MAC], net.ParseIP(old))
					}
				case "over-cap":
					for i := 0; i < 16; i++ {
						ip := net.ParseIP("2001:db8:1::")
						ip[15] = uint8(12 + i)
						dev[hnc08MAC] = append(dev[hnc08MAC], ip)
					}
				}
				return dev
			})
			r := tryNativeRuleSetEx(dir, hnc08MAC, "10", "5")
			if mode == "over-cap" {
				if r.OK || k.countUpserts(0) > 0 || k.countDeletes(0) > 0 {
					t.Fatalf("silently truncated live addresses %+v", r)
				}
				return
			}
			want := []string{limitTestIPv6}
			if mode == "private-rotation" {
				want = []string{old, limitTestIPv6}
			}
			if !r.OK || !slices.Equal(k.uplinkV6[minor], want) {
				t.Fatalf("want %v got %v: %+v", want, k.uplinkV6[minor], r)
			}
		})
	}
}

func TestLimitIFB620IncompleteReadback(t *testing.T) {
	for _, mode := range []string{"ack-only", "ack-only-down", "duplicate", "foreign", "read-failed", "no-ingress", "unreadable-neighbours", "new-interface", "changed-owner", "new-repair-ticket", "lost-v4"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, minor := hnc08Env(t)
			mid, _ := midFromHTBClassMinor(minor)
			nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{limitTestIPv6} }
			read, sync := limitRootFiltersFn, limitSyncV6Fn
			did := false
			switch mode {
			case "unreadable-neighbours":
				stack := ipv6StackStateFn
				t.Cleanup(func() { ipv6StackStateFn = stack })
				ipv6StackStateFn = func() string { return fwStackEnabled }
				limitV6CandidatesFn = func(map[int]bool) (map[string]map[string]ipv6NeighCandidate, error) {
					return nil, errors.New("unreadable")
				}
			case "no-ingress":
				nlReadIngressFiltersFn = func(int) ([]tcIngressFilter, error) {
					return []tcIngressFilter{{priority: 2, protocol: rtnlEthPIP, redirect: hnc08Up, kind: "matchall"}}, nil
				}
			case "foreign":
				k.uplinkV6[hnc08Minor(t, mid%99+1)] = []string{limitTestIPv6}
			case "read-failed":
				limitRootFiltersFn = func(idx int) ([]deviceRootFilter, error) {
					if did {
						return nil, errors.New("truncated filter dump")
					}
					return read(idx)
				}
			}
			limitSyncV6Fn = func(d string, idx, m int, ips []string, up bool, guard func() error) error {
				if !up {
					if mode == "ack-only-down" {
						return nil
					}
					return sync(d, idx, m, ips, up, guard)
				}
				did = true
				switch mode {
				case "ack-only":
					return nil
				case "duplicate":
					ips = append(slices.Clone(ips), limitTestIPv6)
				case "new-interface":
					k.idx["ifb0"] = hnc08NewIf
				case "new-repair-ticket":
					if err := writeFileAtomicWithPerm(limitRepairPath(dir, mid), []byte("new owner\n"), 0600); err != nil {
						t.Fatal(err)
					}
				case "changed-owner":
					nativeCollectDevIPv6Fn = func(string, string, string) []string { return nil }
				case "lost-v4":
					delete(k.uplinkV4, minor)
				}
				return sync(d, idx, m, ips, up, guard)
			}
			r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
			if r.OK {
				t.Fatalf("incomplete readback accepted: %+v", r)
			}
			if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
				t.Fatalf("unexpected persisted rates %s/%s", dn, up)
			}
			switch mode {
			case "no-ingress", "read-failed", "foreign", "unreadable-neighbours":
				if mode != "read-failed" && (did || k.countUpserts(0)+k.countDeletes(0) > 0) {
					t.Fatalf("preflight wrote to kernel %+v", r)
				}
			case "new-interface", "new-repair-ticket":
				if len(k.uplinkV6[minor]) != 0 || k.countUpserts(0) != 2 || k.countDeletes(0) != 0 {
					t.Fatal("write after losing lease", k.upserts, k.uplinkV6)
				}
			}
			if mode == "new-repair-ticket" {
				if b, err := os.ReadFile(limitRepairPath(dir, mid)); err != nil || string(b) != "new owner\n" {
					t.Fatal("overwrote replacement ticket", string(b), err)
				}
			}
			if did && !r.PendingRepair && !(r.Verified && r.Compensated) {
				t.Fatalf("missing repair ticket %+v", r)
			}
			if r.PendingRepair {
				if _, err := os.Stat(limitRepairPath(dir, mid)); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestLimitIFB620UndoClear(t *testing.T) {
	for _, mode := range []string{"same-device", "new-v6-owner", "new-v4-owner"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, minor := hnc08Env(t)
			mid, _ := midFromHTBClassMinor(minor)
			k.uplinkV6[minor] = []string{limitTestIPv6}
			nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{limitTestIPv6} }
			k.delHook = func(_ int, c hnc08Call) error {
				if c.Ifidx == hnc08Up {
					// 模拟用户在内核写入后、配置提交前保存新的限速。
					hnc08Seed(t, dir, "8", "4")
					switch mode {
					case "new-v6-owner":
						nativeCollectDevIPv6Fn = func(string, string, string) []string { return nil }
					case "new-v4-owner":
						limitTestDevices(t, dir, `{"02:5a:00:00:00:79":{"ip":"192.168.43.88","online":true}}`)
					}
				}
				return nil
			}
			r := tryNativeRuleClearEx(dir, hnc08MAC)
			if r.OK || !r.PendingRepair {
				t.Fatal(r)
			}
			if dn, up := hnc08Cfg(t, dir); dn != "8" || up != "4" {
				t.Fatalf("lost concurrent intent %s/%s", dn, up)
			}
			if _, err := os.Stat(limitRepairPath(dir, mid)); err != nil {
				t.Fatal(err)
			}
			if mode == "same-device" {
				if !r.Verified || !r.Compensated || !slices.Equal(k.downlinkV6[minor], []string{limitTestIPv6}) || !slices.Equal(k.uplinkV6[minor], []string{limitTestIPv6}) || k.uplinkV4[minor] != hnc08IP || k.rates[hnc08Up][minor] != hnc08Bps(t, "2") {
					t.Fatalf("selectors not restored %+v", r)
				}
			} else if r.Verified || len(k.uplinkV6[minor]) != 0 || (mode == "new-v4-owner" && k.uplinkV4[minor] != "") {
				t.Fatalf("stale address restored: %+v v4=%v v6=%v", r, k.uplinkV4, k.uplinkV6)
			}
		})
	}
}
