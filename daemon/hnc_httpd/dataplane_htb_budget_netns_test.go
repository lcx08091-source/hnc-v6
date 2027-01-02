//go:build linux && hnc_netns

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// 在一次性的空 Linux netns 中使用真正的 tc、ifb 和 Netlink。外层必须在
// unshare --net 之前导出 HNC_HOST_NET=$(readlink /proc/self/ns/net)。
// 测试不创建外部连接，退出命名空间时销毁临时网络设备。
func TestHTBBudgetIsolatedKernel(t *testing.T) {
	host := os.Getenv("HNC_HOST_NET")
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil || !strings.HasPrefix(host, "net:[") || host == self {
		t.Fatal("需要单独的测试网络命名空间")
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatalf("需要空网络命名空间，当前 %v %v", links, err)
	}
	run := func(name, args string) {
		t.Helper()
		if out, err := exec.Command(name, strings.Fields(args)...).CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v %s", name, args, err, out)
		}
	}
	const iface = "wlan2"
	dir := setupNativeTierTestEnv(t, iface)
	run("ip", "link add wlan2 type dummy")
	run("ip", "link add ifb0 type ifb")
	t.Cleanup(func() {
		run("ip", "link del wlan2")
		run("ip", "link del ifb0")
	})
	setup := func(dev string) int {
		run("ip", "link set "+dev+" up")
		run("tc", "qdisc add dev "+dev+" root handle 1: htb default 9999")
		run("tc", "class add dev "+dev+" parent 1: classid 1:1 htb rate 1000mbit ceil 1000mbit burst 200k cburst 200k")
		run("tc", "class add dev "+dev+" parent 1:1 classid 1:9999 htb rate 1000mbit ceil 1000mbit burst 200k cburst 200k quantum 200000")
		link, err := net.InterfaceByName(dev)
		if err != nil {
			t.Fatal(err)
		}
		return link.Index
	}
	down, up := setup(iface), setup("ifb0")
	run("ip", "addr add 192.168.43.1/24 dev wlan2")
	writeFileT(t, filepath.Join(dir, "run", "tc_root_owned_wlan2"), iface)
	writeFileT(t, filepath.Join(dir, "run", "tc_ifindex_wlan2"), strconv.Itoa(down))
	writeFileT(t, filepath.Join(dir, "run", "tc_ifb_root_ifb0"), strconv.Itoa(up))
	run("tc", "qdisc add dev wlan2 handle ffff: ingress")
	run("tc", "filter add dev wlan2 parent ffff: protocol all pref 2 matchall action mirred egress redirect dev ifb0")
	if !nativeIFBPathReady(down, up) {
		t.Fatal("真实 ifb 重定向未识别")
	}
	fd, err := openRTNetlinkSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer nlCloseSocket(fd)
	const deviceCeil = uint64(2500000)
	install := func(idx, mid int) {
		t.Helper()
		minor, err := htbClassMinorForMid(mid)
		if err != nil {
			t.Fatal(err)
		}
		mark, mask := readDeviceMarkSpec(dir, mid)
		if err := nlUpsertDeviceHTBWithDir(dir, idx, minor, deviceCeil, deviceCeil, 0, 0, 0, mark, mask, fmt.Sprintf("192.168.43.%d", mid), idx == up); err != nil {
			t.Fatalf("安装设备 %d/%d: %v", idx, mid, err)
		}
	}
	read := func(idx int) map[string]HTBClassStat {
		t.Helper()
		cs, err := nlBatchDumpClassesFn(fd, idx)
		if err != nil {
			t.Fatal(err)
		}
		return cs
	}
	check := func(idx int, rootKbps int, ids ...string) {
		t.Helper()
		cs := read(idx)
		root, def, device := DefaultHTBRootRateBps, DefaultHTBRootRateBps, deviceCeil
		if rootKbps > 0 {
			root, def, device = kbpsToBytesPerSec(rootKbps), htbSharedRate, htbSharedRate
			if err := verifyHTBLiveBudget(dir, fd, idx, cs, root); err != nil {
				t.Fatal(err)
			}
		}
		if cs["1:1"].RateBps != root || cs["1:1"].CeilBps != root || cs["1:9999"].RateBps != def || cs["1:9999"].CeilBps != DefaultHTBRootRateBps {
			t.Fatalf("根或默认类 %d/%d: %+v", idx, rootKbps, cs)
		}
		for _, id := range ids {
			if c := cs[id]; c.RateBps != device || c.CeilBps != deviceCeil {
				t.Fatalf("设备 %d/%s: %+v", idx, id, c)
			}
		}
	}
	actor := NewDataplaneActor()
	defer actor.Close()
	apply := func(d, u int) {
		t.Helper()
		if err := tuneGlobalShaperOnActor(actor, dir, d, u); err != nil {
			t.Fatalf("调速 %d/%d: %v", d, u, err)
		}
		if actor.nlFallbacks.Load() != 0 {
			t.Fatal("未走原生 HTB")
		}
		if err, na := verifyRootShaperReadbackInDir(dir, iface, down, ArbiterSnapshot{EffectiveDownKbps: d, EffectiveUpKbps: u}); err != nil || na {
			t.Fatalf("读回 %d/%d: %v %v", d, u, err, na)
		}
	}
	install(down, 5)
	install(up, 5)

	// 60 ms 抖动对应 70/20/10。用真实应用叶队列跨过共享保底的取整边界。
	ratios := ComputeDynamicQoSRatios(60, 0)
	mark, mask := readDeviceMarkSpec(dir, 5)
	batch, err := BuildAppQoSSubtreeNetlinkBatch(down, 5, deviceCeil, deviceCeil, mark, mask, ratios, readPschedTickInUsec())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restoreOwnedSubtree(dir, iface, fd, down, 5, true, batch, ratios); err != nil {
		t.Fatal(err)
	}
	profile := V6NativeRestoreReport{DownstreamIfaces: []string{iface}, QoSRatios: ratios}
	if err := publishAppQoSProfile(dir, profile, []int{down}); err != nil {
		t.Fatal(err)
	}
	checkTiers := func(want [3]uint64) {
		t.Helper()
		cs := read(down)
		got := [3]uint64{cs["1:a015"].RateBps, cs["1:a016"].RateBps, cs["1:a017"].RateBps}
		if got != want {
			t.Fatalf("设备 1:5 的内核应用保底为 %v B/s，期望 %v B/s", got, want)
		}
	}
	unshared := [3]uint64{1750000, 500000, 250000}
	checkTiers(unshared)
	if err := ensureLANFastlaneLocked(dir, down, []string{"192.168.43.1/24"}); err != nil {
		t.Fatal(err)
	}
	if err := ensureLANFastlaneLocked(dir, up, []string{"192.168.43.1/24"}); err == nil || read(up)["1:fffe"].HandleRaw != 0 {
		t.Fatal("上行 IFB 不能创建局域网预算豁免")
	}
	lan := read(down)["1:fffe"]
	apply(1000000, 0)
	install(down, 6)
	install(up, 6)
	check(down, 1000000, "1:5", "1:6")
	check(up, 0, "1:5", "1:6")
	apply(1000000, 0)
	if actor.dedupHits.Load() != 1 {
		t.Fatal("相同请求没有去重")
	}
	run("tc", "class change dev wlan2 parent 1:1 classid 1:5 htb rate 20mbit ceil 20mbit prio 3")
	apply(1000000, 0)
	if actor.dedupHits.Load() != 1 {
		t.Fatal("设备漂移后错误去重")
	}
	check(down, 1000000, "1:5", "1:6")
	run("tc", "class change dev wlan2 parent 1: classid 1:1 htb rate 10mbit ceil 10mbit")
	apply(1000000, 0)
	if actor.dedupHits.Load() != 1 {
		t.Fatal("根漂移后错误去重")
	}
	check(down, 1000000, "1:5", "1:6")
	apply(10000, 1000)
	checkTiers([3]uint64{44, 12, 8})
	check(down, 10000, "1:5", "1:6")
	check(up, 1000, "1:5", "1:6")
	apply(0, 1000000)
	checkTiers(unshared)
	check(down, 0, "1:5", "1:6")
	check(up, 1000000, "1:5", "1:6")
	if err := resetGlobalShaperOnActor(actor, dir); err != nil {
		t.Fatal(err)
	}
	check(down, 0, "1:5", "1:6")
	check(up, 0, "1:5", "1:6")
	beforeD, beforeU := read(down), read(up)
	// 预检并真实写入两方向的保底、下行根后中止，确认精确补偿。
	abort := errors.New("中止后续提交")
	r := htbShaperRequest{profile: globalShaperProfile{dir: dir}, iface: iface, downIdx: down, ifbIdx: up, downKbps: 10000, upKbps: 1000}
	err = reconcileHTBBudget(r, fd, func(current bool) error {
		if current {
			return errors.New("误判为无需写入")
		}
		if _, e := nlTuneGlobalShaperOnSocket(r.profile, fd, down, kbpsToBytesPerSec(10000), 0, 0); e != nil {
			return e
		}
		if read(down)["1:1"].RateBps != kbpsToBytesPerSec(10000) || read(up)["1:5"].RateBps != htbSharedRate {
			return errors.New("中止前未实际变更")
		}
		return abort
	})
	if !errors.Is(err, abort) || errors.Is(err, errHTBIncompleteRollback) {
		t.Fatalf("补偿失败 %v", err)
	}
	for idx, prior := range map[int]map[string]HTBClassStat{down: beforeD, up: beforeU} {
		got := read(idx)
		if len(got) != len(prior) {
			t.Fatalf("补偿后类数改变 %d", idx)
		}
		for id, c := range prior {
			if !htbTermsMatch(got[id], c) {
				t.Fatalf("补偿后 %d/%s 发生漂移 %+v -> %+v", idx, id, c, got[id])
			}
		}
	}
	if !htbTermsMatch(lan, read(down)["1:fffe"]) {
		t.Fatal("误改局域网直通类")
	}
	// 实际执行兼容路径的 tc -batch，两个方向仍由同一套原生预算读回。
	if e := reconcileHTBBudget(r, -1, func(bool) error {
		lines := buildTier3GlobalShaperBatchLines(r.profile, iface, down, r.downKbps, up, r.upKbps)
		return execTier3AtomicBatch(defaultDPTierHooks(), lines, nil, nil)
	}); e != nil {
		t.Fatalf("tc -batch 真实写入 %v", e)
	}
	check(down, 10000, "1:5", "1:6")
	check(up, 1000, "1:5", "1:6")
	// 1 Gbit/s 根不能独自证明是否共享。设备仍在时先看同代的共享保证。
	apply(1000000, 0)
	run("tc", "class del dev wlan2 parent 1:1 classid 1:9999")
	if err := ensureMissingHTBClasses(dir, fd, down, rtnlDefMinor, DefaultHTBRootRateBps); err != nil {
		t.Fatal(err)
	}
	check(down, 1000000, "1:5", "1:6")
	// 没有设备标记才使用静态目标。单向目标不能误传到另一侧。
	hnc07WriteRules(t, dir, true, "1000mbit", "0")
	for _, dev := range []string{"wlan2", "ifb0"} {
		idx := down
		if dev == "ifb0" {
			idx = up
		}
		for _, mid := range []int{5, 6} {
			if err := os.Remove(deviceClassMarker(dir, dev, idx, uint16(mid))); err != nil {
				t.Fatal(err)
			}
		}
		run("tc", "class del dev "+dev+" parent 1:1 classid 1:9999")
		if err := ensureMissingHTBClasses(dir, fd, idx, rtnlDefMinor, DefaultHTBRootRateBps); err != nil {
			t.Fatal(err)
		}
	}
	check(down, 1000000, "1:5", "1:6")
	check(up, 0, "1:5", "1:6")
	// 自定义的默认类不能当成共享标记。第二个接口预检失败必须阻止首个接口提交。
	run("tc", "class change dev ifb0 parent 1:1 classid 1:9999 htb rate 50mbit ceil 500mbit")
	beforeD = read(down)
	if e := reconcileHTBBudget(r, fd, func(bool) error {
		t.Fatal("未完成双侧预检即进入了根写入")
		return nil
	}); e == nil || !strings.Contains(e.Error(), "自定义保底") {
		t.Fatalf("未拒绝未知默认类 %v", e)
	}
	for id, c := range read(down) {
		if !htbTermsMatch(beforeD[id], c) {
			t.Fatalf("预检失败后 %s 被改写", id)
		}
	}
	t.Log("真实 Netlink、双向 HTB、IFB、LAN、设备加入、同速去重与漂移修复、双向补偿和缺类恢复通过")
}
