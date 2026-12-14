package main

import (
	"context"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/neigh"
)

// 第一项受保护，第二项符合回收条件。模拟共享预算在不同阶段耗尽，以及首项自身超时。
// 只模拟邻居表与耗时。由真实的分批逻辑创建、检查并取消每轮的截止时间。
func TestRMAC620CleanupDeadlineRotation(t *testing.T) {
	for _, phase := range []string{"inspect", "recheck", "delete", "readback", "unconfirmed", "first", "stuck", "takeover"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkRMACDeadline620(t, phase) })
		})
	}
}

func checkRMACDeadline620(t *testing.T, phase string) {
	const mac = "de:45:00:00:22:01"
	const ip4, ip6 = "192.168.43.101", "2001:db8::11"
	// commandSet 中的 WaitGroup 不能跨多个独立的 synctest 时钟复用。
	oldCommands := httpCommands
	httpCommands = newCommandSet()
	defer func() {
		httpCommands.stop()
		httpCommands.wait()
		httpCommands = oldCommands
	}()
	dir := t.TempDir()
	s := &server{hncDir: dir}
	now := time.Now()
	rows := gcRows620(1, now)
	rows[mac].(map[string]any)["ipv6"] = ip6
	mmWrite(t, dir, "run/hnc_state", "ACTIVE:wlan1\n")
	mmWrite(t, dir, "data/devices.json", rows)
	mmWrite(t, dir, "data/device_names.json", map[string]string{})
	mmWrite(t, dir, "data/rules.json", map[string]any{"devices": map[string]any{}})
	oldIdx, oldDump, oldDel := neighIfaceIndexFn, rmacDumpNeighbors, rmacExecNeighDel
	defer func() { neighIfaceIndexFn, rmacDumpNeighbors, rmacExecNeighDel = oldIdx, oldDump, oldDel }()
	neighIfaceIndexFn = func(string) (int, error) { return 7, nil }
	var round, reads, calls, visited4 int
	var absent, taken bool
	var started time.Time
	rmacDumpNeighbors = func(f int) ([]neigh.Entry, error) {
		e := neigh.Entry{IfIndex: 7, Family: f, MAC: mac, IP: net.ParseIP(ip6), HasCacheInfo: true, State: neigh.NUDStale, ConfirmedAgo: time.Hour, UpdatedAgo: time.Hour}
		switch f {
		case syscall.AF_INET:
			visited4++
			e.IP, e.State = net.ParseIP(ip4), neigh.NUDPermanent
			delay := 1600 * time.Millisecond
			if phase == "first" {
				delay = 2100 * time.Millisecond
			}
			time.Sleep(delay)
		case syscall.AF_INET6:
			reads++
			if (reads == 1 && (phase == "inspect" || phase == "takeover")) ||
				(reads == 2 && phase == "recheck") ||
				(reads == 3 && (phase == "readback" || phase == "unconfirmed")) {
				time.Sleep(500 * time.Millisecond)
			}
			if phase == "stuck" && reads == 1 {
				time.Sleep(2100 * time.Millisecond)
			}
			if absent {
				return nil, nil
			}
			if phase == "takeover" && round >= 2 && reads >= 2 {
				taken = true
			}
			if taken {
				e.MAC = "de:45:00:00:22:02"
			}
		default:
			t.Fatalf("unexpected family %d", f)
		}
		return []neigh.Entry{e}, nil
	}
	rmacExecNeighDel = func(ctx context.Context, ip, iface string) error {
		if ip != ip6 || iface != "wlan1" || taken || absent || ctx.Err() != nil || reads < 2 {
			t.Fatalf("unexpected removal %s/%s after %d reads", ip, iface, reads)
		}
		if at, ok := ctx.Deadline(); !ok || at.Sub(started) != 2*time.Second {
			t.Fatalf("round deadline changed: %v", at.Sub(started))
		}
		calls++
		if phase == "delete" {
			time.Sleep(500 * time.Millisecond)
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		// 命令返回成功并不等于邻居已经消失。
		if phase != "unconfirmed" || calls > 1 {
			absent = true
		}
		return nil
	}
	target := rmacNeighbor{mac: mac, addr: ip6, iface: "wlan1", index: 7, seen: now.Unix() - 3600}
	for round = 1; round <= 3; round++ {
		reads = 0
		started = time.Now()
		s.rmacReconcile(started)
		t.Logf("round=%d elapsed=%v v4=%d v6=%d calls=%d absent=%t cleared=%t cursor=%s", round, time.Since(started), visited4, reads, calls, absent, s.rmacGC.cleared[target], s.rmacGC.cursor)
		if round == 1 && (time.Since(started) <= 2*time.Second || len(s.rmacGC.cleared) != 0) {
			t.Fatal("first round must time out without confirming removal")
		}
		if round >= 2 && phase != "stuck" && phase != "takeover" && (!absent || len(s.rmacGC.cleared) != 1 || !s.rmacGC.cleared[target]) {
			t.Error("eligible IPv6 entry missed the next complete opportunity")
		}
	}
	switch phase {
	case "stuck", "takeover":
		if calls != 0 || len(s.rmacGC.cleared) != 0 || visited4 < 2 || phase == "takeover" && !taken {
			t.Fatalf("blocked or changed owner: calls=%d visits=%d taken=%t", calls, visited4, taken)
		}
	default:
		want := 1
		if phase == "delete" || phase == "unconfirmed" {
			want = 2
		}
		if calls != want {
			t.Fatalf("delete calls=%d want %d", calls, want)
		}
	}
}
