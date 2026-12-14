package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/devscan"
	"hnc.io/dpid/neigh"
)

// 使用 watchdog 发布前的真实设备表代码。仅推进输入时间，未实际等待五分钟。
// 只在临时目录写文件。系统接口、邻居表及删除命令都由本用例接管。
func TestRMAC620AfterScanEviction(t *testing.T) {
	for _, mode := range []string{"expired", "claimed", "returned", "generation", "corrupt", "duplicate", "off", "restarted", "ruled", "renewed", "named", "present"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, _ := mmFixture(t)
			const mac = "de:45:00:00:22:01"
			const ip = "192.168.43.101"
			start := time.Now().Truncate(time.Second)
			path := filepath.Join(dir, "data/devices.json")
			mmWrite(t, dir, "run/hnc_state", "ACTIVE:wlan1\n")
			pol := defaultRMACPolicy()
			pol.EphemeralGCMinutes = 5
			if err := saveRMACPolicy(dir, pol); err != nil {
				t.Fatal(err)
			}
			table := devscan.NewTable("wlan1", 7)
			entry := neigh.Entry{IfIndex: 7, Family: syscall.AF_INET, MAC: mac, IP: net.ParseIP(ip), HasCacheInfo: true, State: neigh.NUDReachable}
			if !table.Apply(entry, start) {
				t.Fatal("initial device not registered")
			}
			index := 7
			calls, reads := 0, 0
			saved, idx, dump := rmacExecNeighDel, neighIfaceIndexFn, rmacDumpNeighbors
			defer func() { rmacExecNeighDel, neighIfaceIndexFn, rmacDumpNeighbors = saved, idx, dump }()
			neighIfaceIndexFn = func(string) (int, error) { return index, nil }
			rmacDumpNeighbors = func(family int) ([]neigh.Entry, error) {
				reads++
				if calls > 0 {
					return nil, nil
				}
				old := entry
				old.State = neigh.NUDStale
				old.ConfirmedAgo, old.UpdatedAgo = time.Hour, time.Hour
				return []neigh.Entry{old}, nil
			}
			rmacExecNeighDel = func(_ context.Context, addr, ap string) error {
				if addr != ip || ap != "wlan1" {
					t.Fatal("incorrect target", addr, ap)
				}
				calls++
				return nil
			}
			publish := func(offset int) {
				now := start.Add(time.Duration(offset) * time.Second)
				b := table.RenderBoundJSON(nil, nil, nil)
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, now, now); err != nil {
					t.Fatal(err)
				}
				s.rmacReconcile(now)
			}
			publish(0)
			if table.EvictOffline(start.Add(91*time.Second)) != 1 {
				t.Fatal("expected eviction")
			}
			publish(91)
			publish(299)
			if calls != 0 || reads != 0 {
				t.Fatalf("premature commands %d or kernel reads %d", calls, reads)
			}
			if mode == "off" {
				mmWrite(t, dir, "run/hnc_state", "OFF\n")
			}
			if mode == "generation" {
				index = 8
			}
			if mode == "restarted" {
				s = newServer(dir)
			}
			if mode == "ruled" {
				mmWrite(t, dir, "data/rules.json", map[string]any{"devices": map[string]any{mac: map[string]any{"mark_id": 18}}})
			}
			if mode == "named" {
				mmWrite(t, dir, "data/device_names.json", map[string]string{mac: "保留"})
			}
			if mode == "renewed" {
				pol.EphemeralGCMinutes = 20
				if err := saveRMACPolicy(dir, pol); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "returned" || mode == "claimed" || mode == "present" {
				update := entry
				if mode == "claimed" {
					update.MAC = mmNew
				}
				if mode == "returned" {
					update.IP = net.ParseIP("192.168.43.111")
				}
				if !table.Apply(update, start.Add(300*time.Second)) {
					t.Fatal("new owner not registered")
				}
			}
			switch mode {
			case "corrupt":
				filterWrite(t, path, "{")
				s.rmacReconcile(start.Add(300 * time.Second))
			case "duplicate":
				filterWrite(t, path, fmt.Sprintf(`{"%s":{"ip":"%s"},"%s":{}}`, mmNew, ip, mmNew))
				s.rmacReconcile(start.Add(300 * time.Second))
			default:
				publish(300)
			}
			// 曾经换主/换代或丢失连续性后，不能再删除旧地址。
			index = 7
			mmWrite(t, dir, "run/hnc_state", "ACTIVE:wlan1\n")
			table.EvictOffline(start.Add(400 * time.Second))
			publish(400)
			want := 0
			if mode == "expired" {
				want = 1
			}
			if calls != want {
				t.Fatalf("expired neighbor deletions %d, want %d", calls, want)
			}
		})
	}
}

func TestRMAC620DuplicateMembership(t *testing.T) {
	dir, s, ops := mmFixture(t)
	now := time.Now()
	seedAuto620(t, dir, now)
	path := filepath.Join(dir, "data/devices.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	filterWrite(t, path, fmt.Sprintf(`{"%s":{"ip":"192.168.43.201","last_seen":%d},"%s":{"online":false},`, mmOld, now.Unix(), mmOld)+string(b[1:]))
	s.rmacReconcile(now)
	if loadMACAliases(dir)[mmOld] != "" || len(ops.calls) != 0 {
		t.Fatal("duplicate JSON key triggered migration")
	}
}

func TestRMAC620ObservationBounds(t *testing.T) {
	const ap = "wlan1"
	_, s, _ := mmFixture(t)
	now := time.Now().Unix()
	const age = 300
	targets := map[string]rmacNeighbor{}
	for batch := 0; batch < 5; batch++ {
		rows := map[string]any{}
		for i := 0; i < devscan.MaxDevices; i++ {
			mac := fmt.Sprintf("de:45:00:22:%02x:%02x", batch, i)
			rows[mac] = map[string]any{"ip": fmt.Sprintf("192.168.%d.%d", batch+1, i+2), "iface": ap, "mac": mac, "last_seen": now}
		}
		s.rmacTrackRows(rows, targets, ap, 7, now, now-age)
		now += 10
		if len(s.rmacGC.observed) > 2*devscan.MaxDevices || len(targets) != 0 {
			t.Fatalf("retained %d, due %d", len(s.rmacGC.observed), len(targets))
		}
	}
	if len(s.rmacGC.observed) != 2*devscan.MaxDevices {
		t.Fatal("recent bindings lost")
	}
	for _, n := range s.rmacGC.observed {
		if n.seen < now-20 {
			t.Fatal("old entry evicted a new one")
		}
	}
	now += 3600
	s.rmacTrackRows(map[string]any{}, targets, ap, 7, now, now-age)
	if len(s.rmacGC.observed) != 0 || len(targets) != 0 {
		t.Fatal("expired memory retained")
	}
	rows := map[string]any{}
	for _, mac := range []string{mmNew, "de:45:00:22:0a:02"} {
		rows[mac] = map[string]any{"ip": "192.168.43.48", "iface": ap, "mac": mac, "last_seen": now}
	}
	s.rmacTrackRows(rows, targets, ap, 7, now, now-age)
	s.rmacTrackRows(map[string]any{}, targets, ap, 7, now+age, now)
	if len(targets) != 0 {
		t.Fatal("conflicting ownership entered cleanup")
	}
}

func TestRMAC620AmbiguousAddressCase(t *testing.T) {
	_, s, _ := mmFixture(t)
	now := time.Now().Unix()
	const ap = "wlan1"
	const age = 300
	rows := map[string]any{}
	for i, mac := range []string{"de:45:00:22:0a:02", "DE:45:00:22:0A:02"} {
		rows[mac] = map[string]any{"ip": fmt.Sprintf("192.168.43.%d", i+10), "iface": ap, "mac": mac, "last_seen": now}
	}
	targets := map[string]rmacNeighbor{}
	s.rmacTrackRows(rows, targets, ap, 7, now, now-age)
	s.rmacTrackRows(map[string]any{}, targets, ap, 7, now+age, now)
	if len(targets) != 0 {
		t.Error("ambiguous device retained after eviction")
	}
	if got := rmacIdleTargets(rows, ap, 7, now); len(got) != 0 {
		t.Errorf("ambiguous device selected %d times", len(got))
	}
}
