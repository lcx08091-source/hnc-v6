//go:build linux && hnc_kernel_vm

package main

import (
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runUpdateLeashGuest(t *testing.T, dir string, tc func(string) string) {
	idx, _ := nlIfaceIndexByName("wlan2")
	for _, tier := range []string{DataplaneTierNativeNetlink, DataplaneTierAtomicBatch} {
		t.Run(tier, func(t *testing.T) {
			actor := NewDataplaneActor()
			defer actor.Close()
			if err := actor.Do("force_available_tier", func(a *DataplaneActor) error {
				a.probeState = dataplaneProbeSnapshot{tier: tier, index: idx, iface: "wlan2", probedAt: time.Now(), validUntil: time.Now().Add(time.Minute), serial: a.probeSerial.Load()}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			apply := func(rate int) error { return applyUpdateLeashOnActor(actor, dir, 0, rate) }
			tc("filter add dev wlan2 parent 1: protocol all pref 6 handle 0x3000000/0x3000000 fw flowid 1:9999")
			foreign := tc("filter show dev wlan2 parent 1:")
			err := apply(-1)
			got := tc("filter show dev wlan2 parent 1:")
			if err == nil || got != foreign {
				t.Fatalf("UpdateLeash deleted foreign FW signature or claimed success: err=%v before=%q after=%q", err, foreign, got)
			}
			tc("filter del dev wlan2 parent 1: protocol all pref 6 handle 0x3000000 fw")
			tc("class add dev wlan2 parent 1:1 classid 1:9990 htb rate 27Mbit ceil 27Mbit")
			tc("qdisc add dev wlan2 parent 1:9990 handle 7788: fq_codel")
			rates := tc("class show dev wlan2")
			leaves := tc("qdisc show dev wlan2")
			if err := apply(2000); err == nil || tc("class show dev wlan2") != rates || tc("qdisc show dev wlan2") != leaves {
				t.Fatalf("replaced unsigned class: %v", err)
			}
			tc("qdisc del dev wlan2 parent 1:9990 handle 7788:")
			tc("class del dev wlan2 parent 1:1 classid 1:9990")
			// 先按旧签名安装，使用无排队流量的专用 veth 依次核验优先级。
			tc("class add dev wlan2 parent 1:1 classid 1:9990 htb rate 2Mbit ceil 2Mbit prio 7")
			tc("qdisc add dev wlan2 parent 1:9990 handle 9990: fq_codel")
			protocol := "all"
			if tier == DataplaneTierAtomicBatch {
				protocol = "ip"
			}
			tc("filter add dev wlan2 parent 1: protocol " + protocol + " pref 6 handle 0x3000000/0x3000000 fw flowid 1:9990")
			tc("filter add dev wlan2 parent 1: protocol ipv6 pref 7 handle 0x3000000/0x3000000 fw flowid 1:9990")
			runLeashPriorityGuest(t, idx, tc, true)
			if err := apply(2000); err != nil {
				tc("filter show dev wlan2 parent 1:")
				t.Fatal(err)
			}
			if filters := tc("filter show dev wlan2 parent 1:"); strings.Count(filters, "0x3000000/0x3800000") != 2 || strings.Contains(filters, "0x3000000/0x3000000") {
				t.Fatalf("Leash old filters not migrated: %s", filters)
			}
			runLeashPriorityGuest(t, idx, tc, false)
			tc("class change dev wlan2 parent 1:1 classid 1:9990 htb rate 31Mbit ceil 31Mbit prio 7")
			if err := apply(2000); err != nil || !strings.Contains(tc("class show dev wlan2"), "rate 2Mbit ceil 2Mbit") {
				t.Fatalf("same generation digest hid drift: %v", err)
			}
			if !strings.Contains(tc("class show dev ifb0"), "rate 2Mbit ceil 2Mbit") {
				t.Fatal("verified IFB path not used")
			}
			if err := os.WriteFile(dir+"/run/tc_leaf_aqm", []byte("off"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := apply(2000); err != nil || !strings.Contains(tc("qdisc show dev wlan2"), "qdisc pfifo 9990: ") {
				t.Fatalf("disable AQM: %v", err)
			}
			if err := os.Remove(dir + "/run/tc_leaf_aqm"); err != nil {
				t.Fatal(err)
			}
			if err := apply(2000); err != nil || !strings.Contains(tc("qdisc show dev wlan2"), "qdisc fq_codel 9990: ") {
				t.Fatalf("restore AQM: %v", err)
			}
			runLeashMarkedTraffic(t, idx)
			if err := apply(-1); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(tc("class show dev wlan2"), "1:9990") || strings.Contains(tc("filter show dev ifb0 parent 1:"), "1:9990") {
				t.Fatal("leash residue")
			}
			if tier == DataplaneTierAtomicBatch && actor.tier3Batches.Load() == 0 {
				t.Fatal("tier3 fallback did not run")
			}
			t.Log("UpdateLeash guest rejected foreign class, filter and repaired same-index drift")
		})
	}
}

func runLeashMarkedTraffic(t *testing.T, idx int) {
	t.Helper()
	// 仅标记发往专用来宾 veth 对端的 UDP。核验命中类计数和实际出队耗时，不拿命令退出码充当限速结果。
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("192.168.43.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	raw, err := sock.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var opt error
	if err = raw.Control(func(fd uintptr) {
		opt = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 0x03000000)
	}); err != nil || opt != nil {
		t.Fatalf("mark: %v %v", err, opt)
	}
	count := func() uint64 {
		stats, e := nlDumpHTBClassStats(idx)
		if e != nil {
			t.Fatal(e)
		}
		return stats["1:9990"].SentBytes
	}
	before := count()
	start := time.Now()
	target := &net.UDPAddr{IP: net.ParseIP("192.168.43.5"), Port: 15000}
	for i := 0; i < 95; i++ {
		if _, err := sock.WriteToUDP(make([]byte, 1200), target); err != nil {
			t.Fatal(err)
		}
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		sent := count() - before
		elapsed := time.Since(start)
		if sent >= 60000 {
			if elapsed < 110*time.Millisecond {
				t.Fatalf("2 Mbit class released %d bytes too quickly: %s", sent, elapsed)
			}
			t.Logf("real SO_MARK UDP on 1:9990 2Mbit, %d bytes after %s", sent, elapsed)
			return
		}
		if elapsed > 3*time.Second {
			t.Fatalf("marked traffic missing, only %d bytes", sent)
		}
	}
}

func runLeashPriorityGuest(t *testing.T, idx int, tc func(string) string, legacy bool) {
	// 原生设备树使用 pref 1/3；旧脚本或部分重放的 AppQoS 根使用 pref 50/51。
	// 直接发带设备位 + Tier3 位的数据包，确认不会被 1:9990 抢走。
	tc("class add dev wlan2 parent 1:1 classid 1:5 htb rate 80Mbit ceil 80Mbit")
	tc("class add dev wlan2 parent 1:5 classid 1:a017 htb rate 12Mbit ceil 80Mbit")
	tc("filter add dev wlan2 parent 1:5 protocol all pref 2 handle 0x3000000/0x3000000 fw flowid 1:a017")
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("192.168.43.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	raw, err := sock.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var opt error
	if err = raw.Control(func(fd uintptr) {
		opt = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 0x03850000)
	}); err != nil || opt != nil {
		t.Fatalf("mark: %v %v", err, opt)
	}
	for _, p := range []string{"1", "50"} {
		tc("filter add dev wlan2 parent 1: protocol all pref " + p + " handle 0x850000/0xff0000 fw flowid 1:5")
		before, e := nlDumpHTBClassStats(idx)
		if e != nil {
			t.Fatal(e)
		}
		for range 5 {
			if _, err := sock.WriteToUDP(make([]byte, 320), &net.UDPAddr{IP: net.ParseIP("192.168.43.5"), Port: 15000}); err != nil {
				t.Fatal(err)
			}
		}
		ticker := time.NewTicker(10 * time.Millisecond)
		start := time.Now()
		var aq, leash uint64
		for range ticker.C {
			after, e := nlDumpHTBClassStats(idx)
			if e != nil {
				ticker.Stop()
				t.Fatal(e)
			}
			aq, leash = after["1:a017"].SentBytes-before["1:a017"].SentBytes, after["1:9990"].SentBytes-before["1:9990"].SentBytes
			if aq+leash >= 1600 || time.Since(start) > time.Second {
				break
			}
		}
		ticker.Stop()
		t.Logf("legacy=%t SO_MARK=0x03850000 root pref %s, AppQoS Tier3 delta=%d, UpdateLeash delta=%d", legacy, p, aq, leash)
		if legacy && p == "50" {
			if leash < 1600 || aq != 0 {
				t.Fatalf("old competition not reproduced: app=%d leash=%d", aq, leash)
			}
		} else if aq < 1600 || leash != 0 {
			t.Fatalf("device class not respected: app=%d leash=%d", aq, leash)
		}
		tc("filter del dev wlan2 parent 1: protocol all pref " + p + " handle 0x850000 fw")
	}
	tc("filter del dev wlan2 parent 1:5 protocol all pref 2 handle 0x3000000 fw")
	tc("class del dev wlan2 parent 1:5 classid 1:a017")
	tc("class del dev wlan2 parent 1:1 classid 1:5")
}
