//go:build linux || android

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func installLimitIPv6Probe(t *testing.T, dump func() map[string][]net.IP) {
	t.Helper()
	resolve, read := v6ResolveIfaceIndexFn, nativeDumpIPv6NeighFn
	t.Cleanup(func() { v6ResolveIfaceIndexFn, nativeDumpIPv6NeighFn = resolve, read })
	nativeCollectDevIPv6Fn = nil
	v6ResolveIfaceIndexFn = func(name string) (int, error) {
		if name != hnc08Iface {
			t.Fatalf("unexpected query for %s", name)
		}
		return hnc08Down, nil
	}
	nativeDumpIPv6NeighFn = func(allow map[int]bool) (map[string][]net.IP, error) {
		if len(allow) != 1 || !allow[hnc08Down] {
			t.Fatalf("unscoped IPv6 query: %v", allow)
		}
		return dump(), nil
	}
}

func TestLimitPendingIPv6OnlyAttachment(t *testing.T) {
	for _, mode := range []string{"missing", "empty", "retired IPv4", "known without IPv4", "different interface", "offline", "malformed", "conflicting", "link-local", "changed while locking"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			if e := rulesStore.SetDeviceField(dir, hnc08MAC, "limit_pending_sync", true); e != nil {
				t.Fatal(e)
			}
			limitTestDevices(t, dir, "{}")
			const alt = "02:5a:00:00:00:78"
			switch mode {
			case "missing":
				if e := os.Remove(filepath.Join(dir, "data", "devices.json")); e != nil {
					t.Fatal(e)
				}
			case "retired IPv4":
				limitTestDevices(t, dir, fmt.Sprintf("{%q:{%q:%q,%q:true}}", alt, "ip", hnc08IP, "online"))
			case "known without IPv4":
				limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"iface":%q,"ip":"","last_seen":%d}}`, hnc08MAC, hnc08Iface, time.Now().Unix()))
			case "different interface":
				limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"iface":"wlan77","ip":"","last_seen":%d}}`, hnc08MAC, time.Now().Unix()))
			case "offline":
				limitTestDevices(t, dir, fmt.Sprintf("{%q:{%q:false}}", hnc08MAC, "online"))
			case "malformed":
				limitTestDevices(t, dir, "{")
			}
			probes := 0
			installLimitIPv6Probe(t, func() map[string][]net.IP {
				probes++
				ip := net.ParseIP("2001:db8::1234")
				if mode == "link-local" {
					ip = net.ParseIP("fe80::1")
				}
				if mode == "changed while locking" && probes > 1 {
					ip = net.ParseIP("2001:db8::5678")
				}
				live := map[string][]net.IP{hnc08MAC: {ip}}
				if mode == "conflicting" {
					live[alt] = []net.IP{ip}
				}
				return live
			})
			nlPipeFirewallOnlyFn = func(_, _, _, ip string, _ int, _, _ bool) error {
				if ip != "" {
					t.Fatalf("restored retired IPv4 %s", ip)
				}
				return nil
			}
			n := syncPendingOnlineDeviceLimits(dir)
			want := mode == "empty" || mode == "missing" || mode == "retired IPv4" || mode == "known without IPv4"
			if want && (n != 1 || k.countUpserts(0) == 0 || probes < 2) || !want && (n != 0 || k.countUpserts(0)+k.countDeletes(0) != 0) {
				t.Fatalf("attached=%d probes=%d writes=%d", n, probes, k.countUpserts(0))
			}
			if (mode == "offline" || mode == "malformed" || mode == "different interface") && probes != 0 {
				t.Fatalf("ignored explicit offline/broken source: probes=%d", probes)
			}
			checkSchedule(t, dir, !want, "")
		})
	}
}

func TestLimitPendingIPv6ProbeBounded(t *testing.T) {
	k, dir, _ := hnc08Env(t)
	limitTestDevices(t, dir, "{}")
	for i := 1; i <= 9; i++ {
		mac := fmt.Sprintf("02:00:00:00:00:%02x", i)
		if _, e := rulesStore.UpdateDeviceLimit(dir, mac, "", "5", "0", true); e != nil {
			t.Fatal(e)
		}
		if e := rulesStore.SetDeviceField(dir, mac, "limit_pending_sync", true); e != nil {
			t.Fatal(e)
		}
	}
	probes := 0
	installLimitIPv6Probe(t, func() map[string][]net.IP { probes++; return nil })
	now := time.Unix(1797000000, 0)
	c := &limitCtl{hncDir: dir}
	q := &pendingLimitQueue{}
	for s := 0; s < 120; s++ {
		c.syncPendingLimits(nil, q, now.Add(time.Duration(s)*time.Second))
	}
	if probes != 4 || k.countUpserts(0)+k.countDeletes(0) > 0 {
		t.Fatalf("expected one dump per 30 pseudo seconds, probes=%d", probes)
	}
	if e := os.Remove(filepath.Join(dir, "run", "hnc_state")); e != nil {
		t.Fatal(e)
	}
	c.syncPendingLimits(nil, q, now.Add(3*time.Minute))
	if probes != 4 {
		t.Fatal("queried neighbors with hotspot off")
	}
}
