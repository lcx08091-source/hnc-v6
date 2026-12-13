//go:build linux && hnc_kernel_vm

package main

import (
	"encoding/binary"
	"net"
	"os"
	"os/exec"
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
			if err := apply(2000); err == nil || guestStaticClasses(tc("class show dev wlan2")) != guestStaticClasses(rates) || tc("qdisc show dev wlan2") != leaves {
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
			runLeashInterruptedGuest(t, tier, apply, tc)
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

// 只有流量样本是夹具，TC、双栈 mangle、地址读回和真正的 UDP 出队使用隔离内核。
func runLeashFlowGuest(t *testing.T, dir string, idx int) {
	t.Helper()
	ipcmd := func(args string) {
		argv := strings.Fields(args)
		if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("guest %s: %v %s", args, err, out)
		}
	}
	ipcmd("ip netns add wan")
	defer ipcmd("ip netns del wan")
	ipcmd("ip link add wan_up type veth peer name wan0 netns wan")
	defer ipcmd("ip link del wan_up")
	ipcmd("ip addr add 198.18.0.254/24 dev wan_up")
	ipcmd("ip link set wan_up up")
	ipcmd("ip -n wan addr add 198.18.0.1/24 dev wan0")
	ipcmd("ip -n wan link set wan0 up")
	ipcmd("ip -n wan route add 192.168.43.0/24 via 198.18.0.254")
	ipcmd("ip -n peer route add 198.18.0.0/24 via 192.168.43.1")
	defer ipcmd("ip -n peer route del 198.18.0.0/24 via 192.168.43.1")
	// 来宾专用接收端不回送端口不可达，前后两次发送复用同一个连接跟踪条目。
	ipcmd("ip netns exec peer iptables -I OUTPUT 1 -p icmp -j DROP")
	defer ipcmd("ip netns exec peer iptables -D OUTPUT -p icmp -j DROP")
	const fwd = "/proc/sys/net/ipv4/ip_forward"
	old, err := os.ReadFile(fwd)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fwd, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.WriteFile(fwd, old, 0600); err != nil {
			t.Error(err)
		}
	}()
	// 与 HNC_RESTORE 一致，从 PREROUTING 恢复连接的高 16 位。
	ipcmd("iptables -t mangle -N HNC_RESTORE")
	defer ipcmd("iptables -t mangle -X HNC_RESTORE")
	const restore = " HNC_RESTORE -m connmark ! --mark 0x0/0xffff0000 -j CONNMARK --restore-mark --nfmask 0xffff0000 --ctmask 0xffff0000"
	ipcmd("iptables -t mangle -A" + restore)
	defer ipcmd("iptables -t mangle -D" + restore)
	ipcmd("iptables -t mangle -I PREROUTING 1 -j HNC_RESTORE")
	defer ipcmd("iptables -t mangle -D PREROUTING -j HNC_RESTORE")
	srv := newServer(dir)
	e := newUpdateLeashEngine(srv)
	first := leashSample620()
	first.MAC = "02:5a:00:00:00:05"
	first.SrcIP = "192.168.43.5"
	first.DstIP = "198.18.0.1"
	next := first
	next.FlowKey = "other"
	next.DstIP = "198.18.0.2"
	next.DstHost = "swcdn.apple.com"
	now := time.Now()
	sessions := e.ObserveFlows(now, []UpdateFlowInput{first, next})
	if len(sessions) != 2 || e.summary()["applied_count"] != 2 {
		image, _ := exec.Command("iptables", "-t", "mangle", "-S").CombinedOutput()
		t.Fatalf("leash real receipts: %+v table=%s", e.summary(), image)
	}
	send := func() uint64 {
		before, err := nlDumpHTBClassStats(idx)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("ip", "netns", "exec", "wan", os.Args[0], "-test.run", "^TestLeashGuestUDP$")
		cmd.Env = append(os.Environ(), "HNC_LEASH_GUEST_TX=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("guest tx: %s %v", out, err)
		}
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		start := time.Now()
		for range ticker.C {
			after, err := nlDumpHTBClassStats(idx)
			if err != nil {
				t.Fatal(err)
			}
			delta := after["1:9990"].SentBytes - before["1:9990"].SentBytes
			rest := after["1:9999"].SentBytes - before["1:9999"].SentBytes
			if delta+rest >= 1280 {
				return delta
			}
			if time.Since(start) > time.Second {
				t.Fatalf("missing traffic delta %d/%d", delta, rest)
			}
		}
		return 0
	}
	firstSent := send()
	if n := firstSent; n < 1280 {
		t.Fatalf("FORWARD marks missing: %d", n)
	}
	e.mu.Lock()
	for _, s := range sessions {
		if s.DstIP == first.DstIP {
			e.bypassedSet[s.SessionKey] = true
		}
	}
	e.mu.Unlock()
	e.ObserveFlows(now.Add(time.Second), []UpdateFlowInput{first, next})
	if e.summary()["applied_count"] != 1 {
		t.Fatalf("other app target lost: %+v", e.summary())
	}
	bypassSent := send()
	if n := bypassSent; n != 0 {
		t.Errorf("bypassed connection still limited while second target active: %d", n)
	}
	readback, err := exec.Command("iptables", "-t", "mangle", "-vnxL", "HNC_RESTORE").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	restored := false
	for _, line := range strings.Split(string(readback), "\n") {
		f := strings.Fields(line)
		if len(f) > 2 && f[2] == "CONNMARK" && f[0] != "0" {
			restored = true
		}
	}
	if !restored {
		t.Fatalf("no prior connmark restored: %s", readback)
	}
	t.Logf("same forwarded UDP tuple, leashed=%d bypass delta=%d, HNC_RESTORE=%s", firstSent, bypassSent, readback)
	// 另一个更新域名恰好共用相同的客户端 IP 和 CDN 端点，仍须尊重刚才的放行。
	overlap := first
	overlap.FlowKey = "shared"
	overlap.DstHost = "au.download.windowsupdate.com"
	e.ObserveFlows(now.Add(2*time.Second), []UpdateFlowInput{first, next, overlap})
	if st := e.summary(); st["dataplane_status"] != "partial" || st["unapplied_count"] != 1 || st["applied_count"] != 1 || send() != 0 {
		t.Fatalf("shared bypass not honored: %+v", st)
	}
	overlap.DstIP = "198.18.0.3"
	e.ObserveFlows(now.Add(3*time.Second), []UpdateFlowInput{first, next, overlap})
	if st := e.summary(); st["dataplane_status"] != "applied" || st["applied_count"] != 2 || send() != 0 {
		t.Fatalf("distinct endpoints did not recover: %+v", st)
	}
	t.Log("shared endpoint preserved bypass, unrelated target stayed active, distinct endpoint recovered")
	e.ObserveFlows(now.Add(time.Hour), nil)
	if e.summary()["dataplane_status"] != "idle" {
		t.Fatalf("flow cleanup: %+v", e.summary())
	}
	t.Log("real mangle-bound UDP tested with second active target, device-aware rule and cleanup")
}

// 只允许在专用来宾的另一独立网络命名空间发送，不向宿主或互联网发包。
func TestLeashGuestUDP(t *testing.T) {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil || !strings.Contains(string(cmdline), "rdinit=/init") || os.Getenv("HNC_LEASH_GUEST_TX") != "1" {
		t.Skip("requires the dedicated HNC kernel VM")
	}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("198.18.0.1"), Port: 31111})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	for range 4 {
		if _, err := sock.WriteToUDP(make([]byte, 320), &net.UDPAddr{IP: net.ParseIP("192.168.43.5"), Port: 21111}); err != nil {
			t.Fatal(err)
		}
	}
}

// 在真实叶和类之间只中断一条写入，后续恢复仍走生产发送与读回路径。
func runLeashInterruptedGuest(t *testing.T, tier string, apply func(int) error, tc func(string) string) {
	t.Helper()
	stopOnce := func(create bool, rate int) (bool, error) {
		failed := false
		switch tier {
		case DataplaneTierNativeNetlink:
			base := nlBatchSendAckFn
			defer func() { nlBatchSendAckFn = base }()
			nlBatchSendAckFn = func(fd int, m []byte, seq uint32) error {
				kind := binary.LittleEndian.Uint16(m[4:])
				if !failed && (create && kind == rtnlNewTFilter || !create && kind == rtnlDelTClass) {
					failed = true
					return syscall.EPERM
				}
				return base(fd, m, seq)
			}
		case DataplaneTierAtomicBatch:
			h := getDPTierHooks()
			dpTierHooksMu.Lock()
			activeDPHooks.runTier3Cmd = func(bin string, args []string, stdin []byte) error {
				lines := strings.Split(string(stdin), "\n")
				for i, line := range lines {
					if !failed && (create && strings.HasPrefix(line, "filter ") && !strings.HasPrefix(line, "filter del ") || !create && strings.HasPrefix(line, "class del ")) {
						if i > 0 {
							if err := h.runTier3Cmd(bin, args, []byte(strings.Join(lines[:i], "\n")+"\n")); err != nil {
								return err
							}
						}
						failed = true
						return syscall.EPERM
					}
				}
				return h.runTier3Cmd(bin, args, stdin)
			}
			dpTierHooksMu.Unlock()
			defer func() { dpTierHooksMu.Lock(); activeDPHooks = h; dpTierHooksMu.Unlock() }()
		}
		err := apply(rate)
		return failed, err
	}
	check := func(phase string, create bool, rate int) {
		t.Helper()
		if failed, e := stopOnce(create, rate); !failed || e == nil {
			t.Fatalf("%s denial did not reach caller: failed=%t err=%v", phase, failed, e)
		}
		if strings.Contains(tc("class show dev wlan2"), "class htb 1:9990 ") {
			// 测试隔离。当前来宾只允许本用例使用该槽，清理后让另一通道继续验证。
			t.Errorf("%s left an unsigned class", phase)
			tc("class del dev wlan2 parent 1:1 classid 1:9990")
		}
	}
	check("first FW rejected", true, 2000)
	if err := apply(2000); err != nil {
		t.Fatalf("retry after creation failure: %v", err)
	}
	check("last class delete rejected", false, -1)
	if err := apply(-1); err != nil {
		t.Fatalf("retry after teardown failure: %v", err)
	}
	if strings.Contains(tc("class show dev ifb0"), "1:9990") || strings.Contains(tc("filter show dev wlan2 parent 1:"), "1:9990") {
		t.Fatal("retry left class or FW residue")
	}
	if !t.Failed() {
		t.Log("first FW / final class denial surfaced; verified no unsigned class and retried both directions")
	}
}
