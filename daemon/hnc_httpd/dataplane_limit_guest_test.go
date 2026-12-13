//go:build linux && hnc_kernel_vm

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// 仅在无外接网卡的专用 QEMU 客体内编译执行。客体提供独立 veth wlan2 和对端，
// 预建根 1:、1:1、1:9999，并按模式设置 ifb0 + mirred 或仅 ingress。
// 使用真实 netlink / tc，隔离防火墙与 Android 计费/通知，不能据此宣称真机通过。
func TestLimitIsolatedKernel(t *testing.T) {
	cmdline, err := os.ReadFile("/proc/cmdline")
	mode := os.Getenv("HNC_LIMIT_VM_MODE")
	if err != nil || !strings.Contains(string(cmdline), "rdinit=/init") || (mode != "ifb" && mode != "police") {
		t.Skip("requires the dedicated HNC kernel VM")
	}
	dir := setupNativeTierTestEnv(t, "wlan2")
	const mac = "02:5a:00:00:00:05"
	save := func(rel, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	save("data/devices.json", `{"02:5a:00:00:00:05":{"ip":"192.168.43.5","online":true}}`)
	save("data/rules.json", `{"devices":{"02:5a:00:00:00:05":{"mark_id":5,"ip":"192.168.43.5"}}}`)
	idx, err := nlIfaceIndexByName("wlan2")
	if err != nil {
		t.Fatal(err)
	}
	save("run/tc_ifindex_wlan2", strconv.Itoa(idx))
	save("run/tc_root_owned_wlan2", "wlan2")
	if mode == "ifb" {
		ifb, err := nlIfaceIndexByName("ifb0")
		if err != nil {
			t.Fatal(err)
		}
		save("run/tc_ifb_root_ifb0", strconv.Itoa(ifb))
		save("run/capabilities.json", `{"tc_htb":true,"ifb_supported":true,"uplink_supported":true}`)
	} else {
		save("run/capabilities.json", `{"tc_htb":true,"ifb_supported":false,"uplink_police_supported":true}`)
	}
	base, pipe, ipt := nlEnsureFWBaseHooksFn, nlPipeFirewallOnlyFn, nativeIptCmdRunner
	t.Cleanup(func() { nlEnsureFWBaseHooksFn, nlPipeFirewallOnlyFn, nativeIptCmdRunner = base, pipe, ipt })
	nlEnsureFWBaseHooksFn = func() bool { return true }
	nlPipeFirewallOnlyFn = func(string, string, string, string, int, bool, bool) error { return nil }
	nativeIptCmdRunner = func(string, ...string) (string, error) { return "", nil }
	show := func(args string) string {
		b, err := exec.Command("tc", strings.Fields(args)...).CombinedOutput()
		if err != nil {
			t.Fatalf("tc %s %v %s", args, err, b)
		}
		t.Logf("tc %s\n%s", args, b)
		return string(b)
	}
	if mode == "ifb" {
		// 只补缺失的类，保留业务限速。外部附着的默认叶必须阻止补写和 AQM 迁移。
		show("class change dev wlan2 parent 1:1 classid 1:9999 htb rate 450Mbit ceil 450Mbit")
		show("qdisc replace dev wlan2 parent 1:9999 handle 77aa: fq_codel")
		oldQueue := show("qdisc show dev wlan2")
		oldRates := show("class show dev wlan2")
		if err := nlEnsureHTBRootWithDir(dir, idx, rtnlDefMinor, 1250000); err == nil ||
			show("qdisc show dev wlan2") != oldQueue || guestStaticClasses(show("class show dev wlan2")) != guestStaticClasses(oldRates) {
			t.Fatal("default class with external leaf was changed")
		}
		show("qdisc del dev wlan2 parent 1:9999 handle 77aa:")
		if err := nlEnsureHTBRootWithDir(dir, idx, rtnlDefMinor, 1250000); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(show("class show dev wlan2"), "rate 450Mbit") {
			t.Fatal("recovery reset existing default limit")
		}
		show("class del dev wlan2 parent 1:1 classid 1:9999")
		if err := nlEnsureHTBRootWithDir(dir, idx, rtnlDefMinor, 1250000); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(show("class show dev wlan2"), "class htb 1:9999 parent 1:1") {
			t.Fatal("missing default class not restored")
		}
		runTCBatchGuest(t, dir, idx, show)
		runUpdateLeashGuest(t, dir, show)
		runExpressInterruptedGuest(t, dir, show)
		runLANFastlaneGuest(t, dir, idx, show)
		func() {
			prev := nativeIptCmdRunner
			nativeIptCmdRunner = ipt
			defer func() { nativeIptCmdRunner = prev }()
			runLeashFlowGuest(t, dir, idx)
			runTun0Guest(t, dir, idx)
		}()
	}
	for _, pair := range [][2]string{{"10", "2"}, {"10", "0"}, {"0", "2"}, {"20", "5"}, {"0", "0"}} {
		var result limitNativeResult
		if pair[0] == "0" && pair[1] == "0" {
			result = tryNativeRuleClearEx(dir, mac)
		} else {
			result = tryNativeRuleSetEx(dir, mac, pair[0], pair[1])
		}
		t.Logf("mode=%s target=%s/%s result=%+v", mode, pair[0], pair[1], result)
		dn := show("class show dev wlan2")
		ingress := show("filter show dev wlan2 ingress")
		filters, err := readDeviceRootFilters(idx)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("root filters: %+v", filters)
		fw, u32 := false, false
		for _, f := range filters {
			if f.MatchesDevice(5, "192.168.43.5", nil, false) {
				fw = fw || f.Kind == "fw"
				u32 = u32 || f.Kind == "u32"
			}
		}
		if fw != (pair[0] != "0") || u32 != (pair[0] != "0") {
			t.Fatalf("unexpected forward classifier status fw=%v u32=%v", fw, u32)
		}
		if !result.OK || !result.Verified {
			t.Fatalf("unsafe result, ingress=%+v", nlDumpIngressFilterSummary(idx))
		}
		if strings.Contains(dn, "class htb 1:5 ") != (pair[0] != "0") {
			t.Fatal("unexpected downlink class")
		}
		if mode == "ifb" {
			if up := show("class show dev ifb0"); strings.Contains(up, "class htb 1:5 ") != (pair[1] != "0") {
				t.Fatal("unexpected IFB class")
			}
		} else if strings.Contains(ingress, "police") != (pair[1] != "0") {
			t.Fatalf("unexpected police state: %s", fmt.Sprint(pair))
		}
	}

	// 同一优先级被第三方占用时不得清空整组再安装。独立 QEMU 内预置该条目并验证内容未变。
	if mode == "police" {
		for _, testcase := range []struct{ name, spec, remove string }{
			{"u32", "protocol ip pref 105 u32 match ip dst 198.51.100.5/32 flowid 1:9999", "protocol ip pref 105"},
			{"fw", "protocol all pref 1 handle 0x850000/0xff0000 fw flowid 1:9999", "protocol all pref 1"},
		} {
			t.Run(testcase.name, func(t *testing.T) {
				show("filter add dev wlan2 parent 1: " + testcase.spec)
				defer func() {
					_, _ = exec.Command("tc", strings.Fields("filter del dev wlan2 parent 1: "+testcase.remove)...).CombinedOutput()
				}()
				before := show("filter show dev wlan2 parent 1:")
				mark, mask := readDeviceMarkSpec(dir, 5)
				err := nlUpsertDeviceHTBWithDir(dir, idx, 5, 1250000, 1250000, 0, 0, 0, mark, mask, "192.168.43.5", false)
				if err == nil {
					t.Error("expected conflict")
				}
				if after := show("filter show dev wlan2 parent 1:"); after != before {
					t.Error("foreign filter changed")
				}
				if strings.Contains(show("class show dev wlan2"), "class htb 1:5 ") {
					t.Error("device remained after preflight failure")
				}
				_ = nlDeleteDeviceHTB(dir, idx, 5, mark, mask)
				if after := show("filter show dev wlan2 parent 1:"); after != before {
					t.Error("foreign filter deleted")
				}
			})
		}
	}

	if mode == "police" {
		mark, mask := readDeviceMarkSpec(dir, 5)
		if err := nlUpsertDeviceHTBWithDir(dir, idx, 5, 1250000, 1250000, 0, 0, 0, mark, mask, "192.168.43.5", false); err != nil {
			t.Fatal(err)
		}
		fd, err := openRTNetlinkSocket()
		if err != nil {
			t.Fatal(err)
		}
		defer closeRTNetlinkSocket(fd)
		// 一个已归属的设备类上，第三方也可能更换队列。即使类型相同也不能迁移或删掉它。
		show("qdisc replace dev wlan2 parent 1:5 handle 77ab: fq_codel")
		beforeLeaf := show("qdisc show dev wlan2")
		beforeRate := show("class show dev wlan2")
		beforeFilter := show("filter show dev wlan2 parent 1:")
		if err := nlUpsertDeviceHTBWithDir(dir, idx, 5, 2500000, 2500000, 0, 0, 0, mark, mask, "192.168.43.5", false); err == nil {
			t.Fatal("upsert accepted an OEM leaf")
		}
		if err := nlDeleteDeviceHTB(dir, idx, 5, mark, mask); err == nil {
			t.Fatal("deleted a class holding an OEM leaf")
		}
		if n, err := cleanupOwnedHTB(dir, "wlan2", fd, idx, false, nil, nil); err == nil || n != 0 {
			t.Fatalf("stale cleanup modified OEM leaf n=%d err=%v", n, err)
		}
		if show("qdisc show dev wlan2") != beforeLeaf || guestStaticClasses(show("class show dev wlan2")) != guestStaticClasses(beforeRate) || show("filter show dev wlan2 parent 1:") != beforeFilter {
			t.Fatal("foreign leaf or related rules changed")
		}
		show("qdisc del dev wlan2 parent 1:5 handle 77ab:")
		for _, ip := range []string{"2001:db8::5", "2001:db8::6", "2001:db8::6"} {
			if n, err := syncOwnedDeviceV6(dir, fd, idx, 5, []net.IP{net.ParseIP(ip)}, false); err != nil || n != 1 {
				t.Fatalf("IPv6 %s=%d %v", ip, n, err)
			}
		}
		show("filter add dev wlan2 parent 1: protocol ipv6 pref 205 u32 match ip6 dst 2001:db8::100/128 flowid 1:9999")
		before := show("filter show dev wlan2 parent 1:")
		if n, err := syncOwnedDeviceV6(dir, fd, idx, 5, []net.IP{net.ParseIP("2001:db8::8")}, false); err == nil || n != 0 {
			t.Fatal("foreign IPv6 collision not rejected")
		}
		if after := show("filter show dev wlan2 parent 1:"); before != after {
			t.Fatal("foreign IPv6 filter changed")
		}
		show("filter del dev wlan2 parent 1: protocol ipv6 pref 205")
		assignment := []V6AppLimitSlotAssignment{{Slot: 1, Mid: 5, ClassMinor: 0x9001, RateBps: 250000, CeilBps: 250000}}
		for _, aqm := range []string{"auto", "auto", "off", "auto"} {
			batch, err := buildAppLimitSubtreeNetlinkBatchWithAQM(idx, 5, 1250000, 1250000, mark, mask, assignment, false, readPschedTickInUsec(), aqm)
			if err != nil {
				t.Fatal(err)
			}
			n, err := restoreOwnedSubtree(dir, "wlan2", fd, idx, 5, true, batch)
			t.Logf("app limits %s sent=%d err=%v", aqm, n, err)
			show("class show dev wlan2")
			show("filter show dev wlan2 parent 1:5")
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, qos := range []bool{true, true, false} {
			want := map[uint16]uint16{0x9001: 5}
			if qos {
				for tier := 1; tier <= 3; tier++ {
					child, _ := appQoSChildMinor(5, tier)
					want[child] = 5
				}
			}
			if _, err := cleanupOwnedHTB(dir, "wlan2", fd, idx, false, map[uint16]bool{5: true}, want); err != nil {
				t.Fatal(err)
			}
			if qos {
				batch, err := BuildAppQoSSubtreeNetlinkBatch(idx, 5, 1250000, 1250000, mark, mask, QoSDynamicRatios{}, readPschedTickInUsec())
				if err != nil {
					t.Fatal(err)
				}
				if n, err := restoreOwnedSubtree(dir, "wlan2", fd, idx, 5, true, batch); err != nil {
					t.Fatalf("app qos sent=%d err=%v", n, err)
				}
			}
		}
		if n, err := cleanupOwnedHTB(dir, "wlan2", fd, idx, false, nil, nil); err != nil || n == 0 {
			t.Fatalf("teardown %d: %v", n, err)
		}
		if got := show("class show dev wlan2"); strings.Contains(got, "class htb 1:5 ") || strings.Contains(got, "class htb 1:9001 ") {
			t.Fatal("stale class remained")
		}
	}
}

// 由 TestLimitIsolatedKernel 在专用来宾的 wlan2 上调用。取实际分配的
// u32 handle 做撤销，验证同 pref 的第二条 LAN 规则不会被误删。
func runTCBatchGuest(t *testing.T, dir string, idx int, show func(string) string) {
	t.Helper()
	fd, err := openRTNetlinkSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer closeRTNetlinkSocket(fd)
	run := func(msgs [][]byte) int {
		t.Helper()
		n, e := nlApplyOwnedBatchOnSocket(dir, fd, msgs)
		if e != nil {
			show("class show dev wlan2")
			show("qdisc show dev wlan2")
			show("filter show dev wlan2 parent 1:")
			t.Fatalf("batch sent=%d: %v", n, e)
		}
		return n
	}
	const mark = 0x03000000
	upsert := func(rate uint64) [][]byte {
		return buildUpdateLeashUpsertBatch(idx, false, rate, mark, mark, pschedDefaultTickUsec)
	}
	remove := func() [][]byte { return buildUpdateLeashRemoveBatch(idx, false, mark, mark) }
	run(upsert(250000))
	run(append(upsert(125000), upsert(500000)...))
	if !strings.Contains(show("class show dev wlan2"), "rate 4Mbit") {
		t.Fatal("leash did not reflect last update")
	}
	run(append(remove(), upsert(250000)...))
	if !strings.Contains(show("class show dev wlan2"), "rate 2Mbit") {
		t.Fatal("recreated leash mismatch")
	}
	makePair := func(src, dst string) []byte {
		b, e := buildU32LANPairFilterMsg(rtnlNextSeq(), idx, rtnlHtbRootMaj, 2, src, dst, 0x19990)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	const left, right = "192.168.43.0/24", "172.19.0.0/16"
	pairs := [][]byte{makePair(left, right), makePair(right, left)}
	if n := run(pairs); n != 2 {
		t.Fatal(n)
	}
	if n := run(pairs); n != 0 {
		t.Fatalf("duplicate u32 sent %d", n)
	}
	selectors := func() []tcIngressFilter {
		fs, e := nlReadTCFilters(fd, idx, rtnlHtbRootMaj)
		if e != nil {
			t.Fatal(e)
		}
		var out []tcIngressFilter
		for _, f := range fs {
			if f.priority == 2 && f.kind == "u32" && !f.hash && f.classID == 0x19990 {
				out = append(out, f)
			}
		}
		return out
	}
	rows := selectors()
	if len(rows) != 2 || rows[0].handle == rows[1].handle {
		t.Fatalf("unexpected u32: %+v", rows)
	}
	for i, f := range rows {
		if n := run([][]byte{buildDelFilterMsg(rtnlNextSeq(), idx, 0x10000, f.handle, 2, rtnlEthPIP, "u32")}); n != 1 {
			t.Fatal(n)
		}
		got := selectors()
		if len(got) != 1-i || i == 0 && got[0].handle != rows[1].handle {
			t.Fatalf("removed unrelated u32: %+v", got)
		}
	}
	run(remove())
	if n := run(remove()); n != 0 {
		t.Fatalf("duplicate cleanup sent %d", n)
	}
	show("filter add dev wlan2 parent 1: protocol all pref 6 handle 0x3000000/0x3000000 fw flowid 1:9999")
	original := show("filter show dev wlan2 parent 1:")
	if n, e := nlApplyOwnedBatchOnSocket(dir, fd, upsert(125000)); e == nil || n != 0 ||
		show("filter show dev wlan2 parent 1:") != original || strings.Contains(show("class show dev wlan2"), "1:9990") {
		t.Fatalf("conflicting root filter was touched, sent=%d err=%v", n, e)
	}
	show("filter del dev wlan2 parent 1: protocol all pref 6 handle 0x3000000 fw")
	t.Log("tc batch readback verified with dual stack, consecutive updates, selective remove and shared filter protection")
}

func runLANFastlaneGuest(t *testing.T, dir string, idx int, show func(string) string) {
	t.Helper()
	fd, err := openRTNetlinkSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer closeRTNetlinkSocket(fd)
	const left, right = "192.168.43.0/24", "172.19.0.0/16"
	plan := func(subnets ...string) [][]byte {
		b, e := BuildLANFastlaneNetlinkBatch(idx, subnets, readPschedTickInUsec())
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	show("filter add dev wlan2 parent 1: protocol ip pref 2 u32 match ip src 10.3.0.0/16 flowid 1:9999")
	records := func() []tcIngressFilter {
		fs, e := nlReadTCFilters(fd, idx, rtnlHtbRootMaj)
		if e != nil {
			t.Fatal(e)
		}
		return fs
	}
	var foreign tcIngressFilter
	for _, f := range records() {
		if f.priority == 2 && f.kind == "u32" && f.classID == 0x19999 {
			foreign = f
		}
	}
	if foreign.handle == 0 {
		t.Fatal("missing external test selector")
	}
	// 唯一注入点是 fw ACK；旧类读取、创建和补偿都由隔离内核执行。
	send := nlBatchSendAckFn
	defer func() { nlBatchSendAckFn = send }()
	nlBatchSendAckFn = func(fd int, m []byte, seq uint32) error {
		if binary.LittleEndian.Uint16(m[4:]) == rtnlNewTFilter {
			return syscall.EPERM
		}
		return send(fd, m, seq)
	}
	if e := applyOwnedLANFastlaneOnSocket(dir, fd, idx, plan(left)); !errors.Is(e, syscall.EPERM) ||
		strings.Contains(show("class show dev wlan2"), "class htb 1:fffe ") {
		t.Fatalf("first filter rejection left an unsigned class: %v", e)
	}
	writes := 0
	nlBatchSendAckFn = func(fd int, m []byte, seq uint32) error { writes++; return send(fd, m, seq) }
	for _, test := range []struct {
		subnets               []string
		wantPairs, wantWrites int
	}{
		{[]string{left, right}, 4, -1}, {[]string{left, right}, 4, 0}, {[]string{left}, 1, 3}, {nil, 0, 1},
	} {
		writes = 0
		if e := applyOwnedLANFastlaneOnSocket(dir, fd, idx, plan(test.subnets...)); e != nil {
			show("filter show dev wlan2 parent 1:")
			t.Fatalf("LAN plan %v failed: %v", test.subnets, e)
		}
		got, retained := 0, false
		for _, f := range records() {
			if lanPairSelector(f, false) {
				got++
			}
			if sameTCFilter(f, foreign) {
				retained = true
			}
		}
		if got != test.wantPairs || !retained || test.wantWrites >= 0 && writes != test.wantWrites {
			t.Fatalf("%v: selectors=%d retained=%v writes=%d", test.subnets, got, retained, writes)
		}
	}
	show("class show dev wlan2")
	show("filter show dev wlan2 parent 1:")
	var remove [][]byte
	for _, f := range records() {
		if lanFWSignature(f) || sameTCFilter(f, foreign) {
			remove = append(remove, buildDelFilterMsg(rtnlNextSeq(), idx, rtnlHtbRootMaj, f.handle, f.priority, f.protocol, f.kind))
		}
	}
	remove = append(remove, buildDelQdiscMsg(rtnlNextSeq(), idx, v6LANFastlaneHandle, v6LANFastlaneLeafMaj), buildDelClassMsg(rtnlNextSeq(), idx, rtnlHtbRootCls, v6LANFastlaneHandle))
	if _, e := nlSendVerifiedBatch(fd, remove, false); e != nil {
		t.Fatal(e)
	}
	t.Log("LAN private pairs 4 -> 4 (0 writes) -> 1 -> 0, same pref preserved; injected FW denial rolled back new class")
}

// 这里使用真实 ip、iptables、iptables-restore。设备拓扑由专用来宾中的
// wlan2 和 tun0 提供，网关与 VPN 名和用户手机无关。
func runTun0Guest(t *testing.T, dir string, idx int) {
	t.Helper()
	execLine := func(line string) string {
		t.Helper()
		f := strings.Fields(line)
		raw, e := exec.Command(f[0], f[1:]...).CombinedOutput()
		if e != nil {
			t.Fatalf("%s: %v %s", line, e, raw)
		}
		return string(raw)
	}
	release, err := acquireNativeDataplaneLock(dir, "guest_tun0")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	execLine("ip link add tun0 type dummy")
	execLine("ip link set tun0 up")
	execLine("ip -4 rule add pref 8960 to 192.168.43.0/24 lookup main")
	execLine("iptables -t mangle -N HNC_TUN_GUARD_BACKUP")
	ap := V6IfaceProbeInput{Name: "wlan2", Ifindex: idx, OperUp: true, Carrier: true, MTU: 1500, IPv4CIDRs: []string{"192.168.43.1/24"}}
	tun := V6IfaceProbeInput{Name: "tun0", OperUp: true, Carrier: true, MTU: 1400}
	snapshot := func() (V6MultiIfaceSnapshot, []string) {
		return analyzeMultiInterfacesWithLiveRulesDetail([]V6IfaceProbeInput{ap, tun}, "wlan2")
	}
	// 旧版 TCPMSS 与网关规则共用一条链，第二个跳转被内核拒绝。
	old, _ := snapshot()
	for i, line := range old.Tun0Guard.MangleGuardRules {
		old.Tun0Guard.MangleGuardRules[i] = strings.Replace(line, v6Tun0LocalChainName, v6Tun0GuardChainName, 1)
	}
	if e := execTun0IptRestoreOS(BuildTun0GuardRestoreSnippet(old.Tun0Guard)); e != nil {
		t.Fatal(e)
	}
	execLine("iptables -t mangle -I FORWARD 1 -j HNC_TUN_GUARD")
	if out, e := execTun0IptCmdOS("-t", "mangle", "-I", "PREROUTING", "1", "-j", "HNC_TUN_GUARD"); e != nil {
		t.Logf("legacy TCPMSS PREROUTING rejected: %s", out)
	}
	apply := func() {
		t.Helper()
		snap, live := snapshot()
		if e := syncTun0GuardDataplane(dir, &snap, live, false); e != nil || snap.Tun0Guard.LoopRiskDetected {
			t.Fatalf("guard %v: %s\n%s\n%v", e, execLine("ip -4 rule show"), execLine("iptables -t mangle -S"), snap.Tun0Guard)
		}
	}
	apply()
	before := execLine("iptables -t mangle -S")
	t.Logf("migrated VPN rules:\n%s", before)
	if !strings.Contains(before, "-A FORWARD -j HNC_TUN_GUARD\n") || !strings.Contains(before, "-A PREROUTING -j HNC_TUN_LOCAL\n") || strings.Contains(before, "-A PREROUTING -j HNC_TUN_GUARD\n") {
		t.Fatal("wrong hooks")
	}
	apply()
	if execLine("iptables -t mangle -S") != before {
		t.Fatal("non-idempotent hooks")
	}
	execLine("iptables -t mangle -D PREROUTING -j HNC_TUN_LOCAL")
	apply()
	if execLine("iptables -t mangle -S") != before {
		t.Fatal("hook not recovered")
	}
	if err := cleanupTun0Locked(dir); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(execLine("ip -4 rule show"), "192.168.43.0/24") ||
		!strings.Contains(execLine("iptables -t mangle -S"), "-N HNC_TUN_GUARD_BACKUP\n") {
		t.Fatal("unowned rule or similarly named chain removed")
	}
	execLine("ip -4 rule del pref 8960 to 192.168.43.0/24 lookup main")
	execLine("ip -4 rule add pref 8960 to 10.123.0.0/16 lookup main")
	apply()
	rules := execLine("ip -4 rule show")
	t.Logf("owned and external ip rules:\n%s", rules)
	if !strings.Contains(rules, "8961:") || !strings.Contains(rules, "192.168.43.0/24") {
		t.Fatal("reserved slot not avoided")
	}
	if cli := os.Getenv("HNC_TUN0_CLI"); cli != "" {
		release()
		runTun0MaintenanceGuest(t, dir, cli)
	} else if e := cleanupTun0Locked(dir); e != nil {
		t.Fatal(e)
	}
	rules = execLine("ip -4 rule show")
	if strings.Contains(rules, "192.168.43.0/24") || !strings.Contains(rules, "10.123.0.0/16") {
		t.Fatalf("incorrect cleanup: %s", rules)
	}
	if scripts := os.Getenv("HNC_TUN0_SCRIPTS"); scripts != "" {
		release()
		runTun0WorkflowGuest(t, scripts, snapshot, execLine)
	} else {
		execLine("ip link del tun0")
	}
	execLine("ip -4 rule del pref 8960 to 10.123.0.0/16 lookup main")
	execLine("iptables -t mangle -X HNC_TUN_GUARD_BACKUP")
	t.Log("partial 6.1.x migration, hook recovery, duplicate suppression and selective policy routing cleanup passed")
}

// 在来宾配置 HNC_TUN0_CLI 为同源码的 Linux 二进制后，确认停机工具既不与
// 存活 HTTPD 抢占，也不因升级事务损坏而在清理之前执行配置恢复。
func runTun0MaintenanceGuest(t *testing.T, dir, cli string) {
	t.Helper()
	rules := filepath.Join(dir, "data", "rules.json")
	prior, e := os.ReadFile(rules)
	if e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(rules, []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := os.WriteFile(rules, prior, 0600); e != nil {
			t.Error(e)
		}
	}()
	ledger := filepath.Join(dir, "run", tun0OwnershipName)
	saved, e := os.ReadFile(ledger)
	if e != nil {
		t.Fatal(e)
	}
	launch := func(want int, more ...string) {
		t.Helper()
		args := append([]string{"-hnc-dir", dir, "-cleanup-tun0"}, more...)
		cmd := exec.Command(cli, args...)
		out, err := cmd.Output()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want {
			if x, ok := err.(*exec.ExitError); ok {
				t.Logf("stderr=%s", x.Stderr)
			}
			t.Fatalf("%v: want rc=%d got %s, %v", args, want, out, err)
		}
		if want != 0 {
			if b, e := os.ReadFile(ledger); e != nil || string(b) != string(saved) {
				t.Fatalf("failed call mutated ownership %s: %v", b, e)
			}
		} else if strings.TrimSpace(string(out)) != "HNC_TUN0=verified" || tun0CleanupNeeded(dir) {
			t.Fatalf("false or incomplete CLI confirmation: %s", out)
		}
		if b, e := os.ReadFile(rules); e != nil || string(b) != "{" {
			t.Fatalf("maintenance repaired config: %s %v", b, e)
		}
	}
	launch(65, "-recover-backup")
	launch(65, "-rescue-run")
	fd, e := os.OpenFile(filepath.Join(dir, "run", "httpd.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if e := syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		fd.Close()
		t.Fatal(e)
	}
	launch(75)
	if e := fd.Close(); e != nil {
		t.Fatal(e)
	}
	launch(0)
	t.Log("real cleanup-tun0 command passed incompatible flags, singleton exclusion, verified release and corrupt config isolation")
}

// 单独安装最小清理运行目录，避免让其他测试的设备 HTB 树进入清理范围。
// 脚本、维护二进制、策略路由和 xtables 都是真实组件。
func runTun0WorkflowGuest(t *testing.T, scripts string, snapshot func() (V6MultiIfaceSnapshot, []string), execLine func(string) string) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"run", "data", "logs", "bin", "daemon/hnc_httpd"} {
		if e := os.MkdirAll(filepath.Join(dir, name), 0700); e != nil {
			t.Fatal(e)
		}
	}
	install := func(source, relative string) {
		t.Helper()
		if out, e := exec.Command("cp", source, filepath.Join(dir, relative)).CombinedOutput(); e != nil {
			t.Fatalf("install %s: %s %v", relative, out, e)
		}
	}
	for _, name := range []string{"cleanup.sh", "hnc_env.sh", "hnc_proc.sh", "tc_ownership.sh", "hnc_iptables_lifecycle.sh"} {
		install(filepath.Join(scripts, name), "bin/"+name)
	}
	install(os.Getenv("HNC_TUN0_CLI"), "daemon/hnc_httpd/hnc_httpd")
	apply := func() {
		t.Helper()
		unlock, e := acquireNativeDataplaneLock(dir, "guest_tun0_workflow")
		if e != nil {
			t.Fatal(e)
		}
		defer unlock()
		p, lines := snapshot()
		if e := syncTun0GuardDataplane(dir, &p, lines, false); e != nil {
			t.Fatal(e)
		}
		if !tun0CleanupNeeded(dir) || !strings.Contains(execLine("ip -4 rule show"), "8961:") {
			t.Fatal("missing rule before cleanup")
		}
	}
	check := func(step string) {
		t.Helper()
		rules, table := execLine("ip -4 rule show"), execLine("iptables -t mangle -S")
		if strings.Contains(rules, "8961:") || !strings.Contains(rules, "10.123.0.0/16") || strings.Contains(table, "HNC_TUN_GUARD\n") || strings.Contains(table, "HNC_TUN_LOCAL") || !strings.Contains(table, "-N HNC_TUN_GUARD_BACKUP\n") || tun0CleanupNeeded(dir) {
			t.Fatalf("%s left unexpected state: %s %s", step, rules, table)
		}
		t.Logf("verified guest %s cleanup and retained external route and chain", step)
	}
	logs := func() string { b, _ := os.ReadFile(filepath.Join(dir, "logs", "service.log")); return string(b) }
	apply()
	cmd := exec.Command("sh", filepath.Join(dir, "bin", "cleanup.sh"), "rules")
	cmd.Env = append(os.Environ(), "HNC_DIR="+dir)
	if out, e := cmd.CombinedOutput(); e != nil || strings.TrimSpace(string(out)) != "HNC_CLEANUP=verified" {
		t.Fatalf("shell and command cleanup: %v %s %s", e, out, logs())
	}
	check("shell and maintenance command")
	apply()
	if r := actionCleanupRules(dir); !r.OK || r.Status != actionStatusVerified {
		t.Fatalf("HTTPD handoff: %+v %s", r, logs())
	}
	check("HTTPD handoff")
	// 清理冷却与 VPN 退出是两个独立场景。用新一轮主动恢复后的台账验证实际隧道退出。
	if e := os.Remove(filepath.Join(dir, "run", "cleanup_rules.marker")); e != nil {
		t.Fatal(e)
	}
	apply()
	execLine("ip link del tun0")
	if e := retryTun0Cleanup(dir, nil); e != nil {
		t.Fatal(e)
	}
	check("VPN exit")
}

// fq_codel 会为途经该队列的流临时生成只含哈希桶号的统计行（含内核自发的邻居发现）。
// 只排除这些流计数行，保留所有 HTB 速率、父子、叶引用和异常输出；完整 qdisc 另行比较。
func guestStaticClasses(rows string) string {
	var stable []string
	for _, line := range strings.Split(rows, "\n") {
		f := strings.Fields(line)
		if len(f) == 5 && f[0] == "class" && f[1] == "fq_codel" && f[3] == "parent" {
			major, bucket, ok := strings.Cut(f[2], ":")
			_, e1 := strconv.ParseUint(major, 16, 16)
			_, e2 := strconv.ParseUint(bucket, 16, 16)
			if ok && e1 == nil && e2 == nil && f[4] == major+":" {
				continue
			}
		}
		stable = append(stable, line)
	}
	return strings.Join(stable, "\n")
}
