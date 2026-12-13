package main

import (
	"strings"
	"testing"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/shm"
)

func TestSHMAddressTransferDoesNotShareHistory(t *testing.T) {
	const a, b, ip, v6 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "192.168.43.12", "2001:db8::9"
	tracker := newSHMRuntimeTracker()
	observe := func(mac, addr string, n int64) {
		tracker.observePacket(mac, addr, "192.0.2.1", false, 443, 100, true, n)
	}
	tracker.seedARPClient(a, ip, 1000)
	observe(a, ip, 1001)
	observe(a, v6, 1002)
	observe(b, ip, 1003)
	observe(b, v6, 1004)
	observe(a, ip, 1002)
	observe("ff:ff:ff:ff:ff:ff", ip, 1005)
	observe("02:00:00:00:00:00", ip, 1005)
	clients, _ := tracker.conntrackClients(1005)
	if len(clients) != 1 || !strings.EqualFold(clients[0].MAC, b) || len(clients[0].IPs) != 2 {
		t.Fatalf("地址复用仍受旧 MAC 或占位符干扰 %+v", clients)
	}
	slots, _, _ := tracker.snapshot(1005, activity.Snapshot{})
	if len(slots) != 2 {
		t.Fatalf("设备数量错误 %+v", slots)
	}
	for _, slot := range slots {
		if strings.EqualFold(slot.MACString(), a) && (slot.TxBytes != 300 || slot.Flags&(shm.FlagOnline|shm.FlagIPv4|shm.FlagIPv6) != 0) {
			t.Fatalf("旧设备持有新设备地址 %+v", slot)
		}
		if strings.EqualFold(slot.MACString(), b) && (slot.TxBytes != 200 || slot.Flags&shm.FlagOnline == 0) {
			t.Fatalf("新设备统计混入旧设备 %+v", slot)
		}
	}
	observe(b, v6, 1400)
	clients, stale := tracker.conntrackClients(1400)
	if len(clients) != 1 || len(clients[0].IPs) != 1 || clients[0].IPs[0] != v6 || len(stale) != 1 || stale[0] != ip {
		t.Fatalf("IPv6 活动错误续期 IPv4 租约: %+v %+v", clients, stale)
	}
}
