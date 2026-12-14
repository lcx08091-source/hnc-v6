package main

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/neigh"
)

func gcRows620(n int, now time.Time) map[string]any {
	rows := map[string]any{}
	for i := 1; i <= n; i++ {
		mac := fmt.Sprintf("de:45:00:00:22:%02x", i)
		rows[mac] = map[string]any{"mac": mac, "ip": fmt.Sprintf("192.168.43.%d", 100+i), "iface": "wlan1", "online": false, "last_seen": now.Unix() - 3600}
	}
	return rows
}

func TestRMAC620ExpiredCleanup(t *testing.T) {
	for _, mode := range []string{"batch", "drain", "takeover", "moved", "inactive", "dualstack", "named", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, _ := mmFixture(t)
			now := time.Now()
			n := 2
			if mode == "batch" {
				n = 17
			}
			rows := gcRows620(n, now)
			const first = "192.168.43.101"
			const second = "192.168.43.102"
			const alt = "fe80::2"
			state := filepath.Join(dir, "run/hnc_state")
			mmWrite(t, dir, "run/hnc_state", "ACTIVE:wlan1\n")
			if mode == "inactive" {
				filterWrite(t, state, "OFF\n")
			}
			if mode == "moved" {
				filterWrite(t, state, "ACTIVE:wlan2\n")
			}
			if mode == "named" {
				mmWrite(t, dir, "data/device_names.json", map[string]string{"de:45:00:00:22:01": "keep"})
			}
			if mode == "malformed" {
				filterWrite(t, filepath.Join(dir, "data/device_names.json"), "{")
			}
			if mode == "dualstack" {
				rows["de:45:00:00:22:02"].(map[string]any)["ipv6"] = alt
				rows[mmNew] = map[string]any{"mac": mmNew, "iface": "wlan1", "ip": "192.168.43.191", "ipv6": "fe80:0::2", "online": true, "last_seen": now.Unix()}
			}
			mmWrite(t, dir, "data/devices.json", rows)
			var calls []string
			prior, prevIndex, prevLookup := rmacExecNeighDel, neighIfaceIndexFn, rmacDumpNeighbors
			table := map[string]string{}
			for key, r := range gcRows620(n, now) {
				table[r.(map[string]any)["ip"].(string)] = key
			}
			if mode == "dualstack" {
				table[alt] = "de:45:00:00:22:02"
			}
			neighIfaceIndexFn = func(string) (int, error) { return 7, nil }
			rmacDumpNeighbors = func(family int) ([]neigh.Entry, error) {
				var result []neigh.Entry
				for a, m := range table {
					if (family == syscall.AF_INET) != (net.ParseIP(a).To4() != nil) {
						continue
					}
					result = append(result, neigh.Entry{IfIndex: 7, Family: family, MAC: m, IP: net.ParseIP(a), HasCacheInfo: true, State: neigh.NUDStale, ConfirmedAgo: time.Hour, UpdatedAgo: time.Hour})
				}
				return result, nil
			}
			defer func() { neighIfaceIndexFn, rmacDumpNeighbors = prevIndex, prevLookup }()

			defer func() { rmacExecNeighDel = prior }()
			rmacExecNeighDel = func(ctx context.Context, ip, iface string) error {
				if ctx.Err() != nil || iface != "wlan1" {
					t.Errorf("unexpected cleanup context or interface %v %s", ctx.Err(), iface)
				}
				delete(table, ip)
				calls = append(calls, ip)
				if len(calls) == 1 && mode == "drain" {
					s.beginShutdown()
				}
				if len(calls) == 1 && mode == "takeover" {
					rows[mmNew] = map[string]any{"mac": mmNew, "ip": second, "iface": "wlan1", "online": true, "last_seen": now.Unix()}
					mmWrite(t, dir, "data/devices.json", rows)
				}
				return nil
			}
			s.rmacReconcile(now)
			switch mode {
			case "batch":
				if len(calls) != 16 {
					t.Fatalf("first batch %d", len(calls))
				}
				s.rmacReconcile(now.Add(time.Second))
				s.rmacReconcile(now.Add(2 * time.Second))
				if len(calls) != 17 || calls[16] != "192.168.43.117" {
					t.Fatalf("cleanup lost or repeated targets %v", calls)
				}
			case "drain", "takeover":
				if len(calls) != 1 || calls[0] != first {
					t.Fatalf("unexpected cleanup after stop or handover %v", calls)
				}
			case "moved", "inactive", "malformed":
				if len(calls) != 0 {
					t.Fatalf("unexpected cleanup on uncertain identity %v", calls)
				}
			case "named":
				if len(calls) != 1 || calls[0] != second {
					t.Fatalf("named address not protected %v", calls)
				}
			case "dualstack":
				if len(calls) != 2 || calls[0] != first || calls[1] != second {
					t.Fatalf("online IPv6 address not protected %v", calls)
				}
			}
		})
	}
}

// 旧设备即使仍有离线记录，也不能删除新持有者、永久项或刚刚活跃的邻居。
// 没有读到真实撤销时，下一轮须仍能回收。
func TestRMAC620NeighborReadback(t *testing.T) {
	for _, mode := range []string{"reassigned", "new_owner_during_checks", "stop_during_final_read", "recent", "active", "permanent", "incomplete", "multiple", "index", "read_error", "failed", "not_removed", "unreadable_after", "done", "blocked", "policy_changed", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, _ := mmFixture(t)
			now := time.Now()
			mmWrite(t, dir, "run/hnc_state", "ACTIVE:wlan1\n")
			mmWrite(t, dir, "data/devices.json", gcRows620(1, now))
			saved, idx, dump := rmacExecNeighDel, neighIfaceIndexFn, rmacDumpNeighbors
			defer func() { rmacExecNeighDel, neighIfaceIndexFn, rmacDumpNeighbors = saved, idx, dump }()
			calls, reads, ifindex := 0, 0, 7
			neighIfaceIndexFn = func(string) (int, error) { return ifindex, nil }
			const addr = "192.168.43.101"
			const mac = "de:45:00:00:22:01"
			next := false
			rmacDumpNeighbors = func(family int) ([]neigh.Entry, error) {
				reads++
				if family != syscall.AF_INET {
					t.Fatal("unexpected family")
				}
				e := neigh.Entry{IfIndex: 7, Family: family, MAC: mac, IP: net.ParseIP(addr), HasCacheInfo: true, State: neigh.NUDStale, ConfirmedAgo: time.Hour, UpdatedAgo: time.Hour}
				if !next {
					switch mode {
					case "new_owner_during_checks":
						if reads > 1 {
							e.MAC = mmNew
						}
					case "stop_during_final_read":
						if calls > 0 {
							s.beginShutdown()
							return nil, nil
						}
					case "reassigned":
						e.MAC = mmNew
					case "recent":
						e.UpdatedAgo = time.Second
					case "active":
						e.State = neigh.NUDReachable
					case "permanent":
						e.State = neigh.NUDPermanent
					case "incomplete":
						e.HasCacheInfo = false
					case "multiple":
						return []neigh.Entry{e, e}, nil
					case "index":
						ifindex = 8
					case "read_error":
						return nil, syscall.EIO
					case "unreadable_after":
						if calls > 0 {
							return nil, syscall.EIO
						}
					case "done":
						if calls > 0 {
							return nil, nil
						}
					case "blocked":
						mmWrite(t, dir, "data/rules.json", map[string]any{"blacklist": []string{mac}})
					case "policy_changed":
						p := defaultRMACPolicy()
						p.EphemeralGCMinutes = 180
						if err := saveRMACPolicy(dir, p); err != nil {
							t.Fatal(err)
						}
					}
				}
				return []neigh.Entry{e}, nil
			}
			rmacExecNeighDel = func(ctx context.Context, ip, iface string) error {
				calls++
				if ip != addr || iface != "wlan1" || ctx.Err() != nil {
					t.Fatal(ip, iface, ctx.Err())
				}
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 2*time.Second {
					t.Fatal("missing cleanup deadline")
				}
				if mode == "failed" {
					return syscall.EPERM
				}
				if mode == "timeout" {
					return context.DeadlineExceeded
				}
				return nil
			}
			s.rmacReconcile(now)
			switch mode {
			case "stop_during_final_read":
				if calls != 1 || !s.draining.Load() || len(s.rmacGC.cleared) > 0 {
					t.Fatalf("interrupted read marked complete: calls=%d draining=%t cleared=%d", calls, s.draining.Load(), len(s.rmacGC.cleared))
				}
			case "failed", "timeout", "not_removed", "unreadable_after", "done":
				if calls != 1 {
					t.Fatalf("first cleanup calls %d", calls)
				}
				next = true
				s.rmacReconcile(now.Add(time.Second))
				want := 2
				if mode == "done" {
					want = 1
				}
				if calls != want {
					t.Fatalf("cleanup attempts %d want %d", calls, want)
				}
			default:
				if calls != 0 {
					t.Fatalf("unexpected deletion %s, calls %d", mode, calls)
				}
			}
		})
	}
}

func TestRMAC620CleanupFairness(t *testing.T) {
	dir, s, _ := mmFixture(t)
	now := time.Now()
	mmWrite(t, dir, "run/hnc_state", "ACTIVE:wlan1\n")
	mmWrite(t, dir, "data/devices.json", gcRows620(17, now))
	saved, idx, dump := rmacExecNeighDel, neighIfaceIndexFn, rmacDumpNeighbors
	defer func() { rmacExecNeighDel, neighIfaceIndexFn, rmacDumpNeighbors = saved, idx, dump }()
	neighIfaceIndexFn = func(string) (int, error) { return 7, nil }
	var entries []neigh.Entry
	for m, d := range gcRows620(17, now) {
		entries = append(entries, neigh.Entry{IfIndex: 7, Family: syscall.AF_INET, MAC: m, IP: net.ParseIP(d.(map[string]any)["ip"].(string)), HasCacheInfo: true, State: neigh.NUDStale, ConfirmedAgo: time.Hour, UpdatedAgo: time.Hour})
	}
	rmacDumpNeighbors = func(int) ([]neigh.Entry, error) { return entries, nil }
	var calls []string
	rmacExecNeighDel = func(_ context.Context, ip, iface string) error {
		calls = append(calls, ip)
		return syscall.EPERM
	}
	s.rmacReconcile(now)
	if len(calls) != 16 {
		t.Fatalf("first batch %d", len(calls))
	}
	s.rmacReconcile(now.Add(time.Minute))
	if len(calls) != 32 || calls[16] != "192.168.43.117" {
		t.Fatalf("unprocessed device starved %v", calls)
	}
}
