// native_test.go — 看门狗的检查(native.go)。v5.29 T1 时用例名与当时 bin/watchdog.sh
// 的 shell 分支一一对应(注释里的「shell 行 N」是 v5.32 及以前的行号; v5.33 起 shell
// 版已删, Go 是唯一一份)。路径 / 命令全部注入假实现。
package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/nlroute"
	"hnc.io/dpid/tcpath"
)

// natTestEnv 每个用例的假世界: 临时目录当 run/, 注入各外部调用。
type natTestEnv struct {
	runDir  string
	dataDir string
}

func newNatTestEnv(t *testing.T) *natTestEnv {
	t.Helper()
	e := &natTestEnv{runDir: t.TempDir(), dataDir: t.TempDir()}
	oldRun, oldData := natRunDir, natDataDir
	natRunDir, natDataDir = e.runDir, e.dataDir
	t.Cleanup(func() { natRunDir, natDataDir = oldRun, oldData })
	e.resetGlobals(t)
	return e
}

// resetGlobals 重置跨用例的计数(测试间不串)。
func (e *natTestEnv) resetGlobals(t *testing.T) {
	t.Helper()
	oldUnknown := nativeUnknownTotal
	nativeUnknownTotal = 0
	t.Cleanup(func() { nativeUnknownTotal = oldUnknown })
}

// inject 注入探测 / netlink / exec 的假实现并恢复。
func (e *natTestEnv) inject(t *testing.T, iface string, qdiscs []nlroute.Qdisc,
	execFn func(name string, args ...string) (string, int, error)) {
	t.Helper()
	oldHint, oldByN, oldAddrs, oldQ, oldExec := ifaceHintReadFn, netInterfaceByNameFn, netIfAddrsFn, nlQdiscListFn, execCommandFn
	oldClasses := nlHTBClassesFn
	nlHTBClassesFn = func(int) (map[uint32]bool, error) { return map[uint32]bool{0x10001: true}, nil }
	t.Cleanup(func() { nlHTBClassesFn = oldClasses })
	oldMirred, oldTargets := nlIngressMirredFn, iptTargetsPath
	ifaceHintReadFn = func() (string, string, int, bool) { return iface, "", 0, iface != "" }
	if iface == "wlan0" {
		ifaceHintReadFn = readAPBinding
	}
	nlIngressMirredFn = func(int, int) (bool, error) { return false, os.ErrNotExist }
	iptTargetsPath = filepath.Join(e.runDir, "no_such_ip_tables_targets")
	netInterfaceByNameFn = func(name string) (*net.Interface, error) {
		if iface == "" && name != "ifb0" {
			return nil, os.ErrNotExist
		}
		if name != "ifb0" && name != iface {
			return nil, os.ErrNotExist
		}
		return &net.Interface{Name: name, Index: 5, Flags: net.FlagUp}, nil
	}
	netIfAddrsFn = func(*net.Interface) ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.168.43.1").To4(), Mask: net.CIDRMask(24, 32)}}, nil
	}
	nlQdiscListFn = func(idx int) ([]nlroute.Qdisc, error) { return qdiscs, nil }
	if execFn == nil {
		// 默认: 命令都正常, HNC_RESTORE 里有 CONNMARK(健康世界)
		execFn = func(name string, args ...string) (string, int, error) {
			if len(args) > 3 && args[len(args)-1] == "HNC_RESTORE" {
				return "-A HNC_RESTORE -j CONNMARK --restore-mark\n", 0, nil
			}
			return "", 0, nil
		}
	}
	execCommandFn = execFn
	oldSys := sysIfIndexFn
	sysIfIndexFn = func(string) (string, error) { return "5", nil }
	t.Cleanup(func() {
		ifaceHintReadFn, netInterfaceByNameFn, netIfAddrsFn = oldHint, oldByN, oldAddrs
		nlQdiscListFn, execCommandFn, sysIfIndexFn = oldQ, oldExec, oldSys
		nlIngressMirredFn, iptTargetsPath = oldMirred, oldTargets
	})
}

func htbRoot() []nlroute.Qdisc {
	return []nlroute.Qdisc{{Kind: "htb", Handle: 0x10000, Parent: nlroute.TC_H_ROOT}}
}

func (e *natTestEnv) write(t *testing.T, name, content string) {
	t.Helper()
	p := filepath.Join(e.runDir, name)
	if dir := filepath.Dir(p); dir != e.runDir {
		_ = os.MkdirAll(dir, 0o755)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// ── nativeProbeHotspot(shell probe_valid_hotspot, watchdog.sh 572 行起) ──

func TestProbeNativePrivateIP(t *testing.T) {
	// "ip -4 addr show <口>" 有私网 IPv4 → ok + "<口> <IP>"
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", nil, nil)
	r := nativeProbeHotspot()
	if r.unknown || !r.ok || r.iface != "wlan2" || r.ip != "192.168.43.1" {
		t.Fatalf("r=%+v", r)
	}
}

func TestProbeNativeWlan0NotHotspot(t *testing.T) {
	// 探测到 wlan0(手机 STA 口) → 不认(shell: wlan0 直接视为无效)
	e := newNatTestEnv(t)
	e.inject(t, "wlan0", nil, nil)
	if r := nativeProbeHotspot(); !r.unknown {
		t.Fatalf("wlan0 应 unknown: %+v", r)
	}
}

func TestProbeNativeStaleHintUnknown(t *testing.T) {
	// ifacehint 陈旧 / 无 → unknown(probeHotspot 跑一次 hnc_iface.sh get 再判)
	e := newNatTestEnv(t)
	e.inject(t, "", nil, nil)
	if r := nativeProbeHotspot(); !r.unknown {
		t.Fatalf("无探测应 unknown: %+v", r)
	}
}

func TestProbeNativeNoPrivateIPUnknown(t *testing.T) {
	// 网卡没有私网 IPv4(公网 IP / 只有 v6) → unknown
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", nil, nil)
	old := netIfAddrsFn
	netIfAddrsFn = func(*net.Interface) ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("8.8.8.8").To4(), Mask: net.CIDRMask(32, 32)}}, nil
	}
	t.Cleanup(func() { netIfAddrsFn = old })
	if r := nativeProbeHotspot(); !r.unknown {
		t.Fatalf("非私网应 unknown: %+v", r)
	}
}

func TestProbeNativeNoInterfaceUnknown(t *testing.T) {
	// 网卡已消失(改名窗口) → unknown
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", nil, nil)
	old := netInterfaceByNameFn
	netInterfaceByNameFn = func(string) (*net.Interface, error) { return nil, os.ErrNotExist }
	t.Cleanup(func() { netInterfaceByNameFn = old })
	if r := nativeProbeHotspot(); !r.unknown {
		t.Fatalf("网卡缺失应 unknown: %+v", r)
	}
}

// ── nativeCheckHealth(shell check_health, watchdog.sh 271 行起) ──

func TestHealthNativeEmptyIfaceLost(t *testing.T) {
	// shell 行 278: iface 空 → rc=1
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	if rc := nativeCheckHealth(""); rc != natHealthLost {
		t.Fatalf("rc=%d want lost(1)", rc)
	}
}

func TestHealthNativeRestorePendingLost(t *testing.T) {
	// shell 行 280: run/tc_restore_pending 存在 → rc=1
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "tc_restore_pending", "1")
	if rc := nativeCheckHealth("wlan2"); rc != natHealthLost {
		t.Fatalf("rc=%d want lost(1)", rc)
	}
}

func TestHealthNativeRootHTBOK(t *testing.T) {
	// shell 行 289(老版词序)/行 301(根 qdisc): kind=htb 且 parent=root → 过
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "tc_ifindex_wlan2", "5")
	if rc := nativeCheckHealth("wlan2"); rc != natHealthOK {
		t.Fatalf("rc=%d want ok(0)", rc)
	}
}

func TestHealthNativeMqChildHTBOk(t *testing.T) {
	// shell 行 ~301: mq 子队列 htb(handle 1:, 无 root)也算健康
	e := newNatTestEnv(t)
	qs := []nlroute.Qdisc{{Kind: "mq", Parent: nlroute.TC_H_ROOT}, {Kind: "htb", Handle: 0x10000, Parent: 1}}
	e.inject(t, "wlan2", qs, nil)
	e.write(t, "tc_ifindex_wlan2", "5")
	if rc := nativeCheckHealth("wlan2"); rc != natHealthOK {
		t.Fatalf("rc=%d want ok(0)", rc)
	}
}

func TestHealthNativeNoHTBLost(t *testing.T) {
	// qdisc 里没有 htb → rc=1(规则丢了)
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", []nlroute.Qdisc{{Kind: "fq_codel", Parent: nlroute.TC_H_ROOT}}, nil)
	e.write(t, "tc_ifindex_wlan2", "5")
	if rc := nativeCheckHealth("wlan2"); rc != natHealthLost {
		t.Fatalf("rc=%d want lost(1)", rc)
	}
}

func TestHealthNativeNetlinkFailUnknown(t *testing.T) {
	// netlink 查不了 → unknown(checkHealth 按跳过本轮处理, 不误判丢规则)
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", nil, nil)
	old := nlQdiscListFn
	nlQdiscListFn = func(int) ([]nlroute.Qdisc, error) { return nil, os.ErrPermission }
	t.Cleanup(func() { nlQdiscListFn = old })
	if rc := nativeCheckHealth("wlan2"); rc != natHealthUnknown {
		t.Fatalf("rc=%d want unknown", rc)
	}
}

func TestHealthNativeCapTCHTFalseSkipsTC(t *testing.T) {
	// shell 行 291: tc_htb=false → 跳过 tc 检查(不要死循环 restore)
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", nil, nil)
	e.write(t, "capabilities.json", capFixture("wlan2", 5, nowFn(), false, false))
	e.write(t, "tc_ifindex_wlan2", "5")
	if rc := nativeCheckHealth("wlan2"); rc != natHealthOK {
		t.Fatalf("rc=%d want ok(0)", rc)
	}
}

func TestHealthNativeIfindexMismatchLost(t *testing.T) {
	// /sys/class/net/<口>/ifindex(注入的 net 是 5)与 run/tc_ifindex_<口> 不一致 → 1
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "tc_ifindex_wlan2", "9")
	if rc := nativeCheckHealth("wlan2"); rc != natHealthLost {
		t.Fatalf("rc=%d want lost(1)", rc)
	}
}

func TestHealthNativeIptablesChainGoneLost(t *testing.T) {
	// shell 行 316: iptables -S HNC_MARK rc=2 → 链真丢 → 1
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "tc_ifindex_wlan2", "5")
	old := execCommandFn
	execCommandFn = func(name string, args ...string) (string, int, error) {
		if len(args) > 3 && args[len(args)-1] == "HNC_MARK" {
			return "iptables: Bad chain name.\n", 2, &fakeExitErr{code: 2}
		}
		return "-A HNC_RESTORE -j CONNMARK --restore-mark\n", 0, nil
	}
	t.Cleanup(func() { execCommandFn = old })
	if rc := nativeCheckHealth("wlan2"); rc != natHealthLost {
		t.Fatalf("rc=%d want lost(1)", rc)
	}
}

func TestHealthNativeIptablesLockBusyTransient(t *testing.T) {
	// shell 行 320: iptables rc=4(锁抢不到) → 2 跳过本轮, 不 restore
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "tc_ifindex_wlan2", "5")
	old := execCommandFn
	execCommandFn = func(name string, args ...string) (string, int, error) {
		if len(args) > 3 && args[len(args)-1] == "HNC_MARK" {
			return "xtables lock\n", 4, &fakeExitErr{code: 4}
		}
		return "-A HNC_RESTORE -j CONNMARK --restore-mark\n", 0, nil
	}
	t.Cleanup(func() { execCommandFn = old })
	if rc := nativeCheckHealth("wlan2"); rc != natHealthBusy {
		t.Fatalf("rc=%d want busy(2)", rc)
	}
}

func TestHealthNativeRestoreNoConnmarkLost(t *testing.T) {
	// shell 行 335: HNC_RESTORE 里没有 CONNMARK → 1
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "tc_ifindex_wlan2", "5")
	old := execCommandFn
	execCommandFn = func(name string, args ...string) (string, int, error) {
		if len(args) > 3 && args[len(args)-1] == "HNC_RESTORE" {
			return "-A HNC_RESTORE -j MARK --set-mark 0x1\n", 0, nil
		}
		return "", 0, nil
	}
	t.Cleanup(func() { execCommandFn = old })
	if rc := nativeCheckHealth("wlan2"); rc != natHealthLost {
		t.Fatalf("rc=%d want lost(1)", rc)
	}
}

func TestHealthNativeEmptyMarkChainOK(t *testing.T) {
	// shell 行 309 注释: HNC_MARK 链空是合法状态(只看命令 rc, 不看内容)
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "tc_ifindex_wlan2", "5")
	if rc := nativeCheckHealth("wlan2"); rc != natHealthOK {
		t.Fatalf("rc=%d want ok(0)", rc)
	}
}

// fakeExitErr 实现 exec.ExitError 的 ExitCode 接口(避免依赖 os/exec 细节)。
type fakeExitErr struct{ code int }

func (e *fakeExitErr) Error() string { return "exit status" }
func (e *fakeExitErr) ExitCode() int { return e.code }

// ── nativeUplinkOK(shell ensure_tc_uplink_healthy, 725 行起) ──

func TestUplinkCapFalseNoShell(t *testing.T) {
	// shell 行 727: uplink_supported=false → 降级, 不需要 shell 修
	// (shell 版会打降级标记, 这里 native=false, unknown=false)
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "capabilities.json", capFixture("wlan2", 5, nowFn(), true, false))
	if ok, unknown := nativeUplinkOK("wlan2"); ok || unknown {
		t.Fatalf("ok=%v unknown=%v, want false/false", ok, unknown)
	}
}

func TestUplinkIfb0MissingNeedsShell(t *testing.T) {
	// ifb0 不存在 → 需要修(ok=false → 调 shell)
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	old := netInterfaceByNameFn
	netInterfaceByNameFn = func(name string) (*net.Interface, error) {
		if name == "ifb0" {
			return nil, os.ErrNotExist
		}
		return &net.Interface{Name: name, Index: 5}, nil
	}
	t.Cleanup(func() { netInterfaceByNameFn = old })
	if ok, unknown := nativeUplinkOK("wlan2"); ok || unknown {
		t.Fatalf("ok=%v unknown=%v, want false/false", ok, unknown)
	}
}

func TestUplinkIfb0NoRootHTBNeedsShell(t *testing.T) {
	// ifb0 根 qdisc 不是 htb → 需要修
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", nil, nil)
	old := nlQdiscListFn
	nlQdiscListFn = func(int) ([]nlroute.Qdisc, error) {
		return []nlroute.Qdisc{{Kind: "fq_codel", Parent: nlroute.TC_H_ROOT}}, nil
	}
	t.Cleanup(func() { nlQdiscListFn = old })
	if ok, unknown := nativeUplinkOK("wlan2"); ok || unknown {
		t.Fatalf("ok=%v unknown=%v, want false/false", ok, unknown)
	}
}

func TestUplinkMirredMissingNeedsShell(t *testing.T) {
	// tc filter 输出里没有 mirred→ifb0 → 需要修
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	old := execCommandFn
	execCommandFn = func(name string, args ...string) (string, int, error) {
		return "filter parent ffff: protocol ip pref 1 u32 match ...\n", 0, nil
	}
	t.Cleanup(func() { execCommandFn = old })
	if ok, unknown := nativeUplinkOK("wlan2"); ok || unknown {
		t.Fatalf("ok=%v unknown=%v, want false/false", ok, unknown)
	}
}

func TestUplinkAllGoodNoShell(t *testing.T) {
	// ifb0 在 + 根 htb + ingress mirred→ifb0 → 不需要 shell
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	old := execCommandFn
	execCommandFn = func(name string, args ...string) (string, int, error) {
		return "filter parent ffff: protocol all pref 2 matchall action mirred egress redirect dev ifb0\n", 0, nil
	}
	t.Cleanup(func() { execCommandFn = old })
	if ok, unknown := nativeUplinkOK("wlan2"); !ok || unknown {
		t.Fatalf("ok=%v unknown=%v, want true/false", ok, unknown)
	}
}

func TestUplinkTCIngressFallbackParentFFFF(t *testing.T) {
	// ColorOS 魔改 tc: `ingress` 关键字被拒(rc!=0)→ 再试 parent ffff:,
	// 第二种写法看到 mirred → 不需要修
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	old := execCommandFn
	execCommandFn = func(name string, args ...string) (string, int, error) {
		for _, a := range args {
			if a == "ingress" {
				return "Bad syntax\n", 1, &fakeExitErr{code: 1}
			}
		}
		return "filter parent ffff: protocol all pref 2 matchall action mirred egress redirect dev ifb0\n", 0, nil
	}
	t.Cleanup(func() { execCommandFn = old })
	if ok, unknown := nativeUplinkOK("wlan2"); !ok || unknown {
		t.Fatalf("ok=%v unknown=%v, want true/false(parent ffff: 兜底)", ok, unknown)
	}
}

func TestUplinkTCIngressEmptyStillTriesParentFFFF(t *testing.T) {
	// shell: 两种写法是 && 关系(都没看到才修)。`ingress` rc=0 但输出为空
	// (部分 ROM 的 tc 不认 ingress 别名却不报错)→ 仍要试 parent ffff:。
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	old := execCommandFn
	execCommandFn = func(name string, args ...string) (string, int, error) {
		for _, a := range args {
			if a == "ingress" {
				return "", 0, nil
			}
		}
		return "filter parent ffff: protocol all pref 2 matchall action mirred egress redirect dev ifb0\n", 0, nil
	}
	t.Cleanup(func() { execCommandFn = old })
	if ok, unknown := nativeUplinkOK("wlan2"); !ok || unknown {
		t.Fatalf("ok=%v unknown=%v, want true/false", ok, unknown)
	}
}

func TestUplinkTCBothFailUnknown(t *testing.T) {
	// 两种写法都失败 → unknown(退回 shell 判断, 修路径逻辑不搬)
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	old := execCommandFn
	execCommandFn = func(name string, args ...string) (string, int, error) {
		return "nope\n", 1, &fakeExitErr{code: 1}
	}
	t.Cleanup(func() { execCommandFn = old })
	if ok, unknown := nativeUplinkOK("wlan2"); ok || !unknown {
		t.Fatalf("ok=%v unknown=%v, want false/true", ok, unknown)
	}
}

// ── probeHotspot / checkHealth(v5.33: 唯一一份, 不再退回 shell) ──────────

// withDetect 把 ifaceDetectFn 换成计数桩; onDetect 模拟 hnc_iface.sh get 刷新
// run/iface_detect.json 后的世界(可为 nil)。
func withDetect(t *testing.T, onDetect func()) *int {
	t.Helper()
	n := 0
	old := ifaceDetectFn
	ifaceDetectFn = func() bool {
		n++
		if onDetect != nil {
			onDetect()
		}
		return onDetect == nil
	}
	t.Cleanup(func() { ifaceDetectFn = old })
	return &n
}

// noShellAction 任何 watchdog.sh action 被调用都算失败(v5.32 及以前判不了
// 会退回 shell probe_hotspot / check_health)。
func noShellAction(t *testing.T) {
	t.Helper()
	old := runActionFn
	runActionFn = func(name string, _ ...string) actionResult {
		t.Errorf("不该调 shell action %q", name)
		return actionResult{exitCode: 0}
	}
	t.Cleanup(func() { runActionFn = old })
}

func TestProbeHotspotFreshNoDetect(t *testing.T) {
	// 探测结果新鲜且网卡有私网 IPv4 → 直接成功, 不跑 hnc_iface.sh
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", nil, nil)
	noShellAction(t)
	n := withDetect(t, nil)
	r := probeHotspot()
	if r.exitCode != 0 || r.stdout != "wlan2 192.168.43.1" || *n != 0 {
		t.Fatalf("r=%+v detect=%d", r, *n)
	}
}

func TestProbeHotspotStaleRunsDetectOnce(t *testing.T) {
	// 探测陈旧 → 跑一次 hnc_iface.sh get(刷新 iface_detect.json)再判; 不调 shell action
	e := newNatTestEnv(t)
	e.inject(t, "", nil, nil)
	noShellAction(t)
	n := withDetect(t, func() { ifaceHintReadFn = func() (string, string, int, bool) { return "wlan2", "", 0, true } })
	old := netInterfaceByNameFn
	netInterfaceByNameFn = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 5, Flags: net.FlagUp}, nil
	}
	t.Cleanup(func() { netInterfaceByNameFn = old })
	r := probeHotspot()
	if r.exitCode != 0 || r.stdout != "wlan2 192.168.43.1" || *n != 1 {
		t.Fatalf("r=%+v detect=%d, want ok + 1 次探测", r, *n)
	}
}

func TestProbeHotspotStillUnknownIsDown(t *testing.T) {
	// 刷新后仍看不出(热点没开)→ rc 1, 只探测一次(不循环)
	e := newNatTestEnv(t)
	e.inject(t, "", nil, nil)
	noShellAction(t)
	n := withDetect(t, nil)
	r := probeHotspot()
	if r.exitCode != 1 || r.stdout != "" || *n != 1 {
		t.Fatalf("r=%+v detect=%d, want rc1 + 1 次探测", r, *n)
	}
}

func TestCheckHealthUnknownSkipsRound(t *testing.T) {
	// 判不了(netlink 失败)→ 按「临时故障」返回 2(主循环跳过本轮, 不 full_restore),
	// 计 native_unknown; 不再退回 shell check_health。
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", nil, nil)
	noShellAction(t)
	old := nlQdiscListFn
	nlQdiscListFn = func(int) ([]nlroute.Qdisc, error) { return nil, os.ErrPermission }
	t.Cleanup(func() { nlQdiscListFn = old })
	for i := 1; i <= 2; i++ {
		if rc := checkHealth("wlan2", new(limitScan)); rc != natHealthBusy {
			t.Fatalf("rc=%d want busy(2)", rc)
		}
		if nativeUnknownTotal != i {
			t.Fatalf("native_unknown=%d want %d", nativeUnknownTotal, i)
		}
	}
}

func TestCheckHealthPassThrough(t *testing.T) {
	// 判得了 → 原样返回(丢规则 1 / 健康 0), 不计 unknown
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", []nlroute.Qdisc{{Kind: "fq_codel", Parent: nlroute.TC_H_ROOT}}, nil)
	noShellAction(t)
	if rc := checkHealth("wlan2", new(limitScan)); rc != natHealthLost || nativeUnknownTotal != 0 {
		t.Fatalf("rc=%d unknown=%d, want 1 / 0", rc, nativeUnknownTotal)
	}
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "tc_ifindex_wlan2", "5")
	if rc := checkHealth("wlan2", new(limitScan)); rc != natHealthOK {
		t.Fatalf("rc=%d want 0", rc)
	}
}

// ── 快照带出 native_unknown(actionstats 联动) ─────────────────────

func TestSnapshotCarriesNativeUnknown(t *testing.T) {
	old := wdActionsSnapshotExtra
	wdActionsSnapshotExtra = func() int { return 7 }
	t.Cleanup(func() { wdActionsSnapshotExtra = old })
	s := &actionStats{}
	out := s.snapshot(time.Now())
	if out.NativeUnknown != 7 {
		t.Fatalf("NativeUnknown=%d, want 7", out.NativeUnknown)
	}
}

func TestProbeNativeCGNATAndAuthoritativeWlan0(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", nil, nil)

	oldAddrs := netIfAddrsFn
	t.Cleanup(func() { netIfAddrsFn = oldAddrs })
	netIfAddrsFn = func(*net.Interface) ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("100.64.42.1").To4(), Mask: net.CIDRMask(24, 32)}}, nil
	}
	if r := nativeProbeHotspot(); !r.ok || r.ip != "100.64.42.1" {
		t.Fatalf("100.64.0.0/10 应识别为热点私网, got %+v", r)
	}
	netIfAddrsFn = func(*net.Interface) ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("100.128.0.1").To4(), Mask: net.CIDRMask(24, 32)}}, nil
	}
	if r := nativeProbeHotspot(); !r.unknown {
		t.Fatalf("100.128.0.1 超出 /10 应 unknown, got %+v", r)
	}

	// wlan0 仅在 iface_detect.json 明确含 authoritative=true 或 wlan0_ap=true 时放行
	e.inject(t, "wlan0", nil, nil)
	ts := strconv.FormatInt(nowFn().Unix(), 10)
	e.write(t, "iface_detect.json", `{"schema":1,"ts":`+ts+`,"iface":"wlan0","authoritative":false,"wlan0_ap":false}`)
	if r := nativeProbeHotspot(); !r.unknown {
		t.Fatalf("非权威 wlan0 必须保持 unknown, got %+v", r)
	}
	e.write(t, "iface_detect.json", `{"schema":1,"ts":`+ts+`,"iface":"wlan0","authoritative":true}`)
	if r := nativeProbeHotspot(); !r.ok || r.iface != "wlan0" {
		t.Fatalf("authoritative=true 的 wlan0 应放行, got %+v", r)
	}
	e.write(t, "iface_detect.json", `{"schema":1,"ts":`+ts+`,"iface":"wlan0","wlan0_ap":true}`)
	if r := nativeProbeHotspot(); !r.ok || r.iface != "wlan0" {
		t.Fatalf("wlan0_ap=true 的 wlan0 应放行, got %+v", r)
	}
}

func TestHealthNativeIptablesRC1ChainGoneAndWaitFallback(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "tc_ifindex_wlan2", "5")

	// 真机 AOSP: 链不存在时 iptables -S HNC_MARK 返回 rc=1
	old := execCommandFn
	t.Cleanup(func() { execCommandFn = old })
	execCommandFn = func(name string, args ...string) (string, int, error) {
		if len(args) > 0 && args[len(args)-1] == "HNC_MARK" {
			return "iptables: No chain/target/match by that name.\n", 1, &fakeExitErr{code: 1}
		}
		return "-A HNC_RESTORE -j CONNMARK --restore-mark\n", 0, nil
	}
	if rc := nativeCheckHealth("wlan2"); rc != natHealthLost {
		t.Fatalf("AOSP rc=1 丢链应返回 natHealthLost(1), got %d", rc)
	}

	// rc=1 但输出为 xtables 锁忙文案 → 仍判 natHealthBusy(2)
	execCommandFn = func(name string, args ...string) (string, int, error) {
		return "Another app is currently holding the xtables lock: Resource temporarily unavailable\n", 1, &fakeExitErr{code: 1}
	}
	if rc := nativeCheckHealth("wlan2"); rc != natHealthBusy {
		t.Fatalf("锁争用应返回 natHealthBusy(2), got %d", rc)
	}

	// -w 2 → -w → 无 -w 三级回退 + /system/bin/iptables 绝对路径兜底
	var calls []string
	execCommandFn = func(name string, args ...string) (string, int, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "iptables" {
			return "", -1, os.ErrNotExist // 模拟 PATH 缺失, 逼出 /system/bin/iptables
		}
		if len(args) >= 2 && args[0] == "-w" && args[1] == "2" {
			return "iptables v1.4.20: Bad argument `2'\n", 2, &fakeExitErr{code: 2}
		}
		if len(args) >= 1 && args[0] == "-w" {
			return "iptables: unknown option \"-w\"\n", 2, &fakeExitErr{code: 2}
		}
		if args[len(args)-1] == "HNC_RESTORE" {
			return "-A HNC_RESTORE -j CONNMARK --restore-mark\n", 0, nil
		}
		return "-N HNC_MARK\n", 0, nil
	}
	if rc := nativeCheckHealth("wlan2"); rc != natHealthOK {
		t.Fatalf("三级回退 + /system/bin 兜底后应返回 natHealthOK(0), got %d (calls=%v)", rc, calls)
	}
}

func TestHealthNativeConnmarkUnsupportedExemption(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), func(name string, args ...string) (string, int, error) {
		return "-N HNC_RESTORE\n", 0, nil // 链存在但无 CONNMARK 规则
	})
	e.write(t, "tc_ifindex_wlan2", "5")

	// 默认(无 capabilities 标记且无 ip_tables_targets 证据)→ 判丢规则
	if rc := nativeCheckHealth("wlan2"); rc != natHealthLost {
		t.Fatalf("默认缺 CONNMARK 必须判 lost(1), got %d", rc)
	}

	// capabilities.json 明确 xt_connmark=false → 豁免
	e.write(t, "capabilities.json", strings.TrimSuffix(capFixture("wlan2", 5, nowFn(), true, true), "}")+`,"xt_connmark":false}`)
	if rc := nativeCheckHealth("wlan2"); rc != natHealthOK {
		t.Fatalf("xt_connmark=false 应豁免空 HNC_RESTORE, got %d", rc)
	}

	// /proc/net/ip_tables_targets 可读非空且不含 CONNMARK → 豁免; 含 CONNMARK 则不豁免
	e.write(t, "capabilities.json", `{}`)
	e.write(t, "fake_targets", "MARK\nERROR\n")
	iptTargetsPath = filepath.Join(e.runDir, "fake_targets")
	if rc := nativeCheckHealth("wlan2"); rc != natHealthOK {
		t.Fatalf("targets 非空且无 CONNMARK 应豁免, got %d", rc)
	}
	e.write(t, "fake_targets", "MARK\nCONNMARK\nERROR\n")
	if rc := nativeCheckHealth("wlan2"); rc != natHealthLost {
		t.Fatalf("targets 含 CONNMARK 时空链仍应判 lost(1), got %d", rc)
	}
}

func TestUplinkNativeNetlinkMirredFastPath(t *testing.T) {
	e := newNatTestEnv(t)
	forked := 0
	e.inject(t, "wlan2", htbRoot(), func(name string, args ...string) (string, int, error) {
		forked++
		return "filter parent ffff: protocol all pref 2 matchall action mirred egress redirect dev ifb0\n", 0, nil
	})

	nlIngressMirredFn = func(devIdx, ifbIdx int) (bool, error) {
		return true, nil
	}
	if ok, unknown := nativeUplinkOK("wlan2"); !ok || unknown || forked != 0 {
		t.Fatalf("netlink 命中应 0 fork 返回 true/false, got ok=%v unknown=%v forked=%d", ok, unknown, forked)
	}

	nlIngressMirredFn = func(devIdx, ifbIdx int) (bool, error) {
		return false, nil
	}
	if ok, unknown := nativeUplinkOK("wlan2"); ok || unknown || forked != 0 {
		t.Fatalf("netlink 判缺失应 0 fork 返回 false/false, got ok=%v unknown=%v forked=%d", ok, unknown, forked)
	}

	nlIngressMirredFn = func(devIdx, ifbIdx int) (bool, error) {
		return false, errors.New("netlink unavailable")
	}
	if ok, unknown := nativeUplinkOK("wlan2"); !ok || unknown || forked == 0 {
		t.Fatalf("netlink 报错应回退 tc filter show, got ok=%v unknown=%v forked=%d", ok, unknown, forked)
	}
}

func TestRotateLogIfBigCopyTruncatePreservesInode(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "watchdog.log")
	payload := bytes.Repeat([]byte("A"), logMaxBytes+128)
	if err := os.WriteFile(p, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	stBefore, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	inoBefore := stBefore.Sys().(*syscall.Stat_t).Ino

	oldPath := wdLogPath
	wdLogPath = p
	t.Cleanup(func() { wdLogPath = oldPath })

	rotateLogIfBig()

	stAfter, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	inoAfter := stAfter.Sys().(*syscall.Stat_t).Ino
	if inoAfter != inoBefore {
		t.Fatalf("rotateLogIfBig 不允许换 inode: before=%d after=%d", inoBefore, inoAfter)
	}
	if stAfter.Size() != 0 {
		t.Fatalf("原文件应原地截断至 0 字节, got %d", stAfter.Size())
	}
	b1, err := os.ReadFile(p + ".1")
	if err != nil || len(b1) != len(payload) {
		t.Fatalf(".1 备份大小异常: err=%v len=%d want=%d", err, len(b1), len(payload))
	}
}

func TestFrozenHttpdRemovesDNSTakeoverBeforeRestart(t *testing.T) {
	tmp := t.TempDir()
	fakeProc := filepath.Join(tmp, "proc")
	fakeCg2 := filepath.Join(tmp, "cgroup2")
	fakeFreezer := filepath.Join(tmp, "freezer")
	fakePid := os.Getpid() // 借用当前存活进程 PID 验证冻结恢复链路(terminate/spawn 全部桩化)

	_ = os.MkdirAll(filepath.Join(fakeProc, strconv.Itoa(fakePid)), 0o755)
	_ = os.MkdirAll(filepath.Join(fakeCg2, "uid_10123"), 0o755)
	_ = os.MkdirAll(fakeFreezer, 0o755)
	_ = os.WriteFile(filepath.Join(fakeProc, strconv.Itoa(fakePid), "cmdline"), []byte("hnc_httpd\x00"), 0o644)
	_ = os.WriteFile(filepath.Join(fakeProc, strconv.Itoa(fakePid), "cgroup"), []byte("0::/uid_10123\n"), 0o644)
	_ = os.WriteFile(filepath.Join(fakeCg2, "uid_10123", "cgroup.freeze"), []byte("1\n"), 0o644)

	binFile := filepath.Join(tmp, "hnc_httpd")
	pidFile := filepath.Join(tmp, "httpd.pid")
	_ = os.WriteFile(binFile, []byte("fake"), 0o755)
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(fakePid)), 0o644)

	oldProc, oldCg2, oldFrz := wdProcRoot, wdCgroupV2Root, wdDevFreezerRoot
	oldDNS, oldTerm, oldSpawn := dnsTakeoverRemoveFn, terminateFrozenDaemonFn, spawnDaemonFn
	wdProcRoot, wdCgroupV2Root, wdDevFreezerRoot = fakeProc, fakeCg2, fakeFreezer

	var seq []string
	dnsTakeoverRemoveFn = func() { seq = append(seq, "dns_remove") }
	terminateFrozenDaemonFn = func(pid int) { seq = append(seq, "terminate") }
	spawnDaemonFn = func(bin string, args []string, logPath, pf string) error {
		seq = append(seq, "spawn")
		return nil
	}
	lastRestartMu.Lock()
	delete(lastRestart, "hnc_httpd")
	lastRestartMu.Unlock()

	t.Cleanup(func() {
		wdProcRoot, wdCgroupV2Root, wdDevFreezerRoot = oldProc, oldCg2, oldFrz
		dnsTakeoverRemoveFn, terminateFrozenDaemonFn, spawnDaemonFn = oldDNS, oldTerm, oldSpawn
	})

	ensureDaemonRunning(daemonSpec{
		name:     "hnc_httpd",
		binPath:  binFile,
		args:     []string{"-hnc-dir", tmp},
		logFile:  filepath.Join(tmp, "httpd.log"),
		pidFile:  pidFile,
		cooldown: time.Millisecond,
	})

	want := "dns_remove,terminate,spawn"
	if got := strings.Join(seq, ","); got != want {
		t.Fatalf("冻结恢复顺序错误: got %q, want %q", got, want)
	}
	if b, err := os.ReadFile(filepath.Join(fakeCg2, "cgroup.procs")); err != nil || strings.TrimSpace(string(b)) != strconv.Itoa(fakePid) {
		t.Fatalf("应写入 /sys/fs/cgroup/cgroup.procs 迁出冻结组, err=%v data=%q", err, string(b))
	}
	if b, err := os.ReadFile(filepath.Join(fakeProc, strconv.Itoa(fakePid), "oom_score_adj")); err != nil || strings.TrimSpace(string(b)) != "-900" {
		t.Fatalf("应写入 oom_score_adj=-900, err=%v data=%q", err, string(b))
	}
}

func TestDaemonPidReusedNeverKillsSystemServerAndRespawns(t *testing.T) {
	tmp := t.TempDir()
	fakeProc := filepath.Join(tmp, "proc")
	fakeCg2 := filepath.Join(tmp, "cgroup2")
	fakeFreezer := filepath.Join(tmp, "freezer")
	reusedPid := os.Getpid() // 借用当前测试进程 PID: 若误发 SIGTERM/SIGKILL 测试进程当场死亡!

	pidDir := filepath.Join(fakeProc, strconv.Itoa(reusedPid))
	_ = os.MkdirAll(pidDir, 0o755)
	_ = os.MkdirAll(filepath.Join(fakeCg2, "uid_1000"), 0o755)
	_ = os.MkdirAll(fakeFreezer, 0o755)
	_ = os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("system_server\x00"), 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::/uid_1000\n"), 0o644)
	_ = os.WriteFile(filepath.Join(fakeCg2, "uid_1000", "cgroup.freeze"), []byte("1\n"), 0o644)

	oldProc, oldCg2, oldFrz := wdProcRoot, wdCgroupV2Root, wdDevFreezerRoot
	oldDNS, oldTerm, oldSpawn := dnsTakeoverRemoveFn, terminateFrozenDaemonFn, spawnDaemonFn
	wdProcRoot, wdCgroupV2Root, wdDevFreezerRoot = fakeProc, fakeCg2, fakeFreezer
	t.Cleanup(func() {
		wdProcRoot, wdCgroupV2Root, wdDevFreezerRoot = oldProc, oldCg2, oldFrz
		dnsTakeoverRemoveFn, terminateFrozenDaemonFn, spawnDaemonFn = oldDNS, oldTerm, oldSpawn
	})

	// 1. daemonPidAlive 对 cmdline="system_server\x00" 必须返回 false, 且真实 terminateFrozenDaemon 绝不杀该进程
	if daemonPidAlive(reusedPid, "hnc_httpd") || daemonPidAlive(reusedPid, "hotspotd") || daemonPidAlive(reusedPid, "hnc_watchdog", "watchdog.sh") {
		t.Fatal("cmdline=system_server 的复用 PID 绝不能判为守护进程存活")
	}
	terminateFrozenDaemon(reusedPid) // 若未校验 cmdline 会直接 SIGTERM 当前 go test 进程!

	// 2. ensureDaemonRunning(hnc_httpd): 发现 pidfile 指向 system_server 时不得调 terminateFrozenDaemonFn, 而是安全重拉
	httpdBin := filepath.Join(tmp, "hnc_httpd")
	httpdPidFile := filepath.Join(tmp, "httpd.pid")
	_ = os.WriteFile(httpdBin, []byte("fake"), 0o755)
	_ = os.WriteFile(httpdPidFile, []byte(strconv.Itoa(reusedPid)), 0o644)

	var seq []string
	dnsTakeoverRemoveFn = func() { seq = append(seq, "dns_remove") }
	terminateFrozenDaemonFn = func(pid int) { seq = append(seq, "KILLED_WRONG_PID") }
	spawnDaemonFn = func(bin string, args []string, logPath, pf string) error {
		seq = append(seq, "spawn:"+filepath.Base(bin))
		return nil
	}
	lastRestartMu.Lock()
	delete(lastRestart, "hnc_httpd")
	delete(lastRestart, "hotspotd")
	lastRestartMu.Unlock()

	ensureDaemonRunning(daemonSpec{
		name:     "hnc_httpd",
		binPath:  httpdBin,
		args:     []string{"-hnc-dir", tmp},
		logFile:  filepath.Join(tmp, "httpd.log"),
		pidFile:  httpdPidFile,
		cooldown: time.Millisecond,
	})
	if got := strings.Join(seq, ","); got != "dns_remove,spawn:hnc_httpd" {
		t.Fatalf("PID 复用时不应强杀 system_server 且应重拉 hnc_httpd: got %q", got)
	}

	// 3. ensureDaemonRunning(hotspotd): 发现 pidfile 指向 system_server 时不漏拉已死的 hotspotd
	seq = nil
	hsBin := filepath.Join(tmp, "hotspotd")
	hsPidFile := filepath.Join(tmp, "hotspotd.pid")
	_ = os.WriteFile(hsBin, []byte("fake"), 0o755)
	_ = os.WriteFile(hsPidFile, []byte(strconv.Itoa(reusedPid)), 0o644)
	ensureDaemonRunning(daemonSpec{
		name:     "hotspotd",
		binPath:  hsBin,
		args:     []string{"-d"},
		logFile:  filepath.Join(tmp, "hotspotd.log"),
		pidFile:  hsPidFile,
		cooldown: time.Millisecond,
	})
	if got := strings.Join(seq, ","); got != "spawn:hotspotd" {
		t.Fatalf("PID 复用时不应误认 hotspotd 存活而漏拉: got %q", got)
	}

	// 4. 验证空 cmdline 回退 comm 匹配与 shell watchdog.sh 兼容
	_ = os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte{}, 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "comm"), []byte("hotspotd\n"), 0o644)
	if !daemonPidAlive(reusedPid, "hotspotd") {
		t.Fatal("cmdline 为空时应回退 comm 识别 hotspotd")
	}
	_ = os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("/system/bin/sh\x00/data/local/hnc/bin/watchdog.sh\x00"), 0o644)
	if !daemonPidAlive(reusedPid, "hnc_watchdog", "watchdog.sh") {
		t.Fatal("应兼容识别 sh bin/watchdog.sh")
	}
}

func TestCleanupRulesMarkerSuppressesRestoreAndAppLimitReplay(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 11, 24, 12, 0, 0, 0, time.Local)}
	rec := newActionRec()
	rec.rc["check_health"] = 1 // 模拟 cleanup.sh rules 清空规则后健康检查返回失败
	withFakeEnv(t, clk, rec)

	markerPath := filepath.Join(natRunDir, "cleanup_rules.marker")
	if err := os.WriteFile(markerPath, []byte(strconv.FormatInt(clk.now.Unix(), 10)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	throttle := &restoreThrottle{}
	aux := &activeAux{}
	// 连续 8 轮(跨越 480s < 600s)健康检查失败: 必须静默跳过, 0 次 full_restore, 绝不误入 passiveMode
	for i := 0; i < 8; i++ {
		iv := handleActive("wlan0", throttle, aux)
		if iv != intervalNormal {
			t.Fatalf("round %d: marker 有效期内应返回 intervalNormal, got %v", i, iv)
		}
		if throttle.passiveMode || throttle.windowCount != 0 || rec.counts["full_restore"] != 0 {
			t.Fatalf("round %d: marker 有效期内不应累加惩罚或执行 full_restore: passive=%v win=%d restores=%d",
				i, throttle.passiveMode, throttle.windowCount, rec.counts["full_restore"])
		}
		clk.now = clk.now.Add(60 * time.Second)
	}

	// 验证 appLimitStep 在 marker 有效期内(<600s)不重灌已被清空的应用限速规则
	dataTmp := t.TempDir()
	scriptTmp := filepath.Join(t.TempDir(), "apply_app_limits.sh")
	dirtyTmp := filepath.Join(natRunDir, "app_limit.dirty")
	_ = os.WriteFile(filepath.Join(dataTmp, "app_limits.flat"), []byte("02:5a:00:00:00:01 video 2000\n"), 0o644)
	_ = os.WriteFile(scriptTmp, []byte("#!/system/bin/sh\n"), 0o755)
	_ = os.WriteFile(dirtyTmp, []byte("1"), 0o644)

	appliedCount := 0
	oldScriptFn := runAppScriptFn
	runAppScriptFn = func(p string) error {
		if p == scriptTmp {
			appliedCount++
		}
		return nil
	}
	t.Cleanup(func() { runAppScriptFn = oldScriptFn })
	var retry appLimitRetry
	var lastApply time.Time
	retry.step(scriptTmp, dirtyTmp, dataTmp, natRunDir, &lastApply)
	if appliedCount != 0 {
		t.Fatalf("cleanup_rules.marker 有效期内不应重放 apply_app_limits.sh, applied=%d", appliedCount)
	}

	// 拨过 600s 有效期(此时距最初已 > 600s): marker 自动过期删除, 恢复 full_restore 与应用限速重放
	clk.now = clk.now.Add(180 * time.Second)
	iv := handleActive("wlan0", throttle, aux)
	if iv != intervalRecovery || rec.counts["full_restore"] != 1 {
		t.Fatalf("marker 过期后应恢复 full_restore: iv=%v restores=%d", iv, rec.counts["full_restore"])
	}
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("过期的 cleanup_rules.marker 应被清理, stat err=%v", err)
	}
	retry.step(scriptTmp, dirtyTmp, dataTmp, natRunDir, &lastApply)
	if appliedCount != 1 {
		t.Fatalf("marker 过期后应恢复执行 apply_app_limits.sh, applied=%d", appliedCount)
	}
}

func TestHealthDetectsLostOnlineDeviceClass(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	oldNow, oldClasses := nowFn, nlHTBClassesFn
	nowFn = func() time.Time { return time.Unix(1000, 0) }
	t.Cleanup(func() { nowFn, nlHTBClassesFn = oldNow, oldClasses })
	rules := `{"devices":{
		"aa:bb:cc:dd:ee:01":{"mark_id":1,"down_mbps":25,"limit_enabled":true},
		"aa:bb:cc:dd:ee:02":{"mark_id":2,"down_mbps":5,"limit_enabled":false},
		"aa:bb:cc:dd:ee:03":{"mark_id":3,"down_mbps":5},
		"aa:bb:cc:dd:ee:04":{"mark_id":4,"down_mbps":5}
	}}`
	devices := `{
		"aa:bb:cc:dd:ee:01":{"iface":"wlan2","last_seen":999},
		"aa:bb:cc:dd:ee:02":{"iface":"wlan2","last_seen":999},
		"aa:bb:cc:dd:ee:03":{"iface":"wlan2","last_seen":800},
		"aa:bb:cc:dd:ee:04":{"iface":"wlan1","last_seen":999}
	}`
	for name, data := range map[string]string{"rules.json": rules, "devices.json": devices} {
		if err := os.WriteFile(filepath.Join(e.dataDir, name), []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	handles := map[uint32]bool{0x10001: true, 0x10100: true}
	nlHTBClassesFn = func(index int) (map[uint32]bool, error) {
		if index != 5 {
			t.Fatalf("ifindex=%d", index)
		}
		return handles, nil
	}
	if got := nativeCheckHealth("wlan2"); got != natHealthOK {
		t.Fatalf("healthy classes: got %d", got)
	}
	delete(handles, 0x10100)
	if got := nativeCheckHealth("wlan2"); got != natHealthDeviceClassLost {
		t.Fatalf("lost device class with an intact root: got %d", got)
	}
	nlHTBClassesFn = func(int) (map[uint32]bool, error) { return nil, syscall.EINTR }
	if got := nativeCheckHealth("wlan2"); got != natHealthUnknown {
		t.Fatalf("interrupted class dump: got %d", got)
	}
}

func TestUplinkRequiresExactDuplexRedirect(t *testing.T) {
	for _, tc := range []struct {
		dump string
		ok   bool
	}{
		{"filter protocol ip action mirred egress redirect dev ifb0\n", false},
		{"filter protocol all action mirred egress redirect dev ifb01\n", false},
		{"filter protocol all action mirred egress mirror dev ifb0\n", false},
		{"filter protocol all action mirred ingress redirect dev ifb0\n", false},
		{"filter protocol ip pref 2 u32\n match 00000000/00000000 at 0\n mirred (Egress Redirect to device ifb0) stolen\nfilter protocol ipv6 pref 3 u32\n match 00000000/00000000 at 0\n mirred (Egress Redirect to device ifb0) stolen\n", true},
		{"filter protocol all pref 2 matchall\n mirred (Egress Redirect to device ifb0) stolen\n", true},
	} {
		if got := tcpath.FromText(tc.dump).Complete(true); got != tc.ok {
			t.Errorf("dump %q: got %v want %v", tc.dump, got, tc.ok)
		}
	}
}

func TestUplinkDownLinkOrMissingClassNeverHealthy(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	nlIngressMirredFn = func(int, int) (bool, error) { return true, nil }
	oldClass := nlHTBClassesFn
	t.Cleanup(func() { nlHTBClassesFn = oldClass })
	nlHTBClassesFn = func(int) (map[uint32]bool, error) { return map[uint32]bool{}, nil }
	if ok, _ := nativeUplinkOK("wlan2"); ok {
		t.Error("missing IFB main class should require recovery")
	}
	nlHTBClassesFn = func(int) (map[uint32]bool, error) { return map[uint32]bool{0x10001: true}, nil }
	netInterfaceByNameFn = func(name string) (*net.Interface, error) { return &net.Interface{Name: name, Index: 7}, nil }
	if ok, _ := nativeUplinkOK("wlan2"); ok {
		t.Error("IFB down should require recovery")
	}
}

func TestWatchdogProbePermissionNotAPDown(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "ap0", nil, nil)
	n := withDetect(t, nil)
	netInterfaceByNameFn = func(string) (*net.Interface, error) { return nil, syscall.EACCES }
	if r := probeHotspot(); r.exitCode != 2 || *n != 1 {
		t.Fatalf("permission failure mistaken for AP down: %#v, %d", r, *n)
	}
}

func TestHealthNativeInterruptedLimit620(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "tc_ifindex_wlan2", "5")
	// 首次限速中断，持久化只有编号，没有可供常规检查的速率。
	if err := os.WriteFile(filepath.Join(e.dataDir, "devices.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dataDir, "rules.json"), []byte(`{"devices":{"aa:bb:cc:dd:ee:08":{"mark_id":9}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		if rc := nativeCheckHealth("wlan2"); rc != want {
			t.Errorf("健康检查=%d 期望=%d", rc, want)
		}
	}
	for _, id := range []string{"0", "03", "100", "8.tmp", "83.1", "-1", "13.bak"} {
		e.write(t, "tc_limit_repair_"+id, "?")
	}
	check(natHealthOK)
	lock := filepath.Join(e.runDir, "tc_action.lock")
	if err := os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	e.write(t, "tc_limit_repair_9", "aa:bb:cc:dd:ee:08 9\n")
	check(natHealthOK)
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(lock, old, old); err != nil {
		t.Fatal(err)
	}
	check(natHealthDeviceClassLost)
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	check(natHealthDeviceClassLost)
	if err := os.Remove(filepath.Join(e.runDir, "tc_limit_repair_9")); err != nil {
		t.Fatal(err)
	}
	check(natHealthOK)
	e.write(t, "tc_limit_repair_99", "aa:bb:cc:dd:ee:08 99\n")
	check(natHealthDeviceClassLost)
	e.write(t, "tc_restore_pending", "limit\n")
	check(natHealthLost)
}

func TestHealthNativeRestoreInterrupted620(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", htbRoot(), nil)
	e.write(t, "tc_ifindex_wlan2", "5")
	e.write(t, "tc_restore_pending.working", "limit\n")
	if rc := nativeCheckHealth("wlan2"); rc != natHealthLost {
		t.Fatalf("恢复进程中断后没有识别已领取请求: %d", rc)
	}
}

// 单项检查不依赖上一轮的限速地址。
func nativeCheckHealth(iface string) int { return new(limitScan).nativeCheckHealth(iface) }
func checkOnlineDownlinkClasses(iface string) int {
	return new(limitScan).checkOnlineDownlinkClasses(iface)
}
func nativeUplinkOK(iface string) (bool, bool) { return new(limitScan).nativeUplinkOK(iface) }
