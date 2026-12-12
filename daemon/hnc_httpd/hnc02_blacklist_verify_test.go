package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// HNC-02 回归: 黑名单核验不能把「读取成功但只有默认链 / 规则不完整」判成双栈生效。
//
// 复现条件(交接清单): 验证器拿到整张 filter 表, IPv4 分支整表搜 MAC, IPv6 分支要求已有 HNC_CTRL 才检查 MAC;
// 读取成功 + IPv4 正常 + IPv6 只有默认链时, 分支可能直接走到 hit。

const hnc02MAC = "aa:bb:cc:dd:ee:77"

func hnc02Spec() dpControlledSpec {
	return dpControlledSpec{
		mac:         hnc02MAC,
		name:        "HNC-02 黑名单设备",
		ip:          "192.168.43.177",
		online:      true,
		blacklisted: true,
	}
}

func hnc02Health(v4OK, v6OK, v6Applicable bool) dpReadHealth {
	return dpReadHealth{
		downHTBReadOK:         true,
		tcFilterReadOK:        true,
		iptFilterV4OK:         v4OK,
		iptFilterV6OK:         v6OK,
		iptFilterV6Applicable: v6Applicable,
	}
}

func hnc02Verdict(h dpReadHealth, v4, v6 string) (verdict, reasonCode, label, reason string) {
	v, code, lbl, rsn, _, _ := dpComputeDeviceVerdictEx(
		true, hnc02Spec(), h, "", false, false,
		TCClassStats{}, TCClassStats{}, 0, 0, 0, false, 0,
		false, false, nil, nil, nil, false,
		v4, v6, DataplaneBPFMaps{}, DataplaneOffloadGuard{}, "IDLE",
	)
	return v, code, lbl, rsn
}

// HNC 真实下发形态(v6_native_subtrees.go buildFirewallPayloadsWithIPv6):
// tcp REJECT/DROP + udp 443 DROP + MAC 全量 DROP + 按 IP 的补充阻断。
const (
	hnc02V4Full = "-P FORWARD ACCEPT\n-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n" +
		"-A HNC_CTRL -m mac --mac-source " + hnc02MAC + " -p tcp -j REJECT --reject-with tcp-reset\n" +
		"-A HNC_CTRL -m mac --mac-source " + hnc02MAC + " -p udp --dport 443 -j DROP\n" +
		"-A HNC_CTRL -m mac --mac-source " + hnc02MAC + " -j DROP\n" +
		"-A HNC_CTRL -s 192.168.43.177/32 -m mac --mac-source " + hnc02MAC + " -j DROP\n" +
		"-A HNC_CTRL -d 192.168.43.177/32 -j DROP\n"
	hnc02V6Full = "-P FORWARD ACCEPT\n-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n" +
		"-A HNC_CTRL -m mac --mac-source " + hnc02MAC + " -p tcp -j REJECT --reject-with tcp-reset\n" +
		"-A HNC_CTRL -m mac --mac-source " + hnc02MAC + " -p udp --dport 443 -j DROP\n" +
		"-A HNC_CTRL -m mac --mac-source " + hnc02MAC + " -j DROP\n" +
		"-A HNC_CTRL -d 2409:8a00:1234::77/128 -j DROP\n"
	hnc02V6DefaultOnly = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
)

// HNC-02-1: 双栈开启, IPv4 完整, IPv6 读取成功但只有默认链 → 不得返回双栈 hit。
func TestHNC02V6OnlyDefaultChainsIsNotDualStackHit(t *testing.T) {
	v, code, label, reason := hnc02Verdict(hnc02Health(true, true, true), hnc02V4Full, hnc02V6DefaultOnly)
	if v == "hit" {
		t.Fatalf("IPv6 只有默认链时不得返回双栈 hit: verdict=%q code=%q reason=%s", v, code, reason)
	}
	if v != "missing_rule" || code != "blacklist_v6_missing" || label != "IPv6 阻断缺失" {
		t.Fatalf("应判 missing_rule/blacklist_v6_missing/IPv6 阻断缺失, got verdict=%q code=%q label=%q", v, code, label)
	}
	if !strings.Contains(reason, "没有 HNC_CTRL 链") {
		t.Fatalf("原因必须说明 IPv6 侧缺链: %q", reason)
	}
}

// HNC-02-2: 其他链 / 注释 / 只有 ACCEPT / 仅单协议 / 链未挂接 / 非转发路径 / 取反匹配, 均不能判完整阻断。
func TestHNC02NotFullBlockCases(t *testing.T) {
	cases := []struct {
		name string
		dump string
	}{
		{"MAC 只在其他链", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_OTHER -m mac --mac-source " + hnc02MAC + " -j DROP\n"},
		{"MAC 只出现在注释", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m comment --comment \"blocked " + hnc02MAC + "\" -j DROP\n"},
		{"只有 ACCEPT", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + hnc02MAC + " -j ACCEPT\n"},
		{"仅阻断一个协议", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + hnc02MAC + " -p tcp -j DROP\n"},
		{"链未挂接", "-N HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + hnc02MAC + " -j DROP\n"},
		{"只挂在 INPUT(非转发路径)", "-N HNC_CTRL\n-A INPUT -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + hnc02MAC + " -j DROP\n"},
		{"取反匹配不算阻断", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac ! --mac-source " + hnc02MAC + " -j DROP\n"},
		{"整条链缺失", hnc02V6DefaultOnly},
	}
	for _, c := range cases {
		v := parseFWBlockVerdict(c.dump, hnc02MAC)
		if v.Effective() {
			t.Errorf("%s: 不得判为有效全量阻断: %+v", c.name, v)
		}
		verdict, code, _, _ := hnc02Verdict(hnc02Health(true, true, true), c.dump, hnc02V6Full)
		if verdict != "missing_rule" || code != "blacklist_v4_missing" {
			t.Errorf("%s: v4 侧应判 missing_rule/blacklist_v4_missing, got verdict=%q code=%q", c.name, verdict, code)
		}
	}
}

// HNC-02-3: 两侧有效且已挂接应通过; 读取失败应 unavailable; 明确单栈且 v4 有效时按单栈显示。
func TestHNC02BothSidesValidReadFailureAndSingleStack(t *testing.T) {
	// 两侧有效
	v, code, label, reason := hnc02Verdict(hnc02Health(true, true, true), hnc02V4Full, hnc02V6Full)
	if v != "hit" || code != "blacklist_rules_ready" || label != "黑名单阻断生效" {
		t.Fatalf("双栈规则就绪应通过, got verdict=%q code=%q label=%q", v, code, label)
	}
	if !strings.Contains(reason, "规则就绪") {
		t.Fatalf("必须说明证据等级(规则就绪≠流量命中): %q", reason)
	}
	if got := dpEvidenceOf(hnc02Spec(), v); got != dpEvidenceRuleReady {
		t.Fatalf("黑名单 hit 必须标注证据等级 rule_ready, got %q", got)
	}

	// 读取失败 → unavailable(严禁伪报生效或空闲)
	v2, code2, _, _ := hnc02Verdict(hnc02Health(false, true, true), hnc02V4Full, hnc02V6Full)
	if v2 != "unavailable" || code2 != "iptables_read_failed" {
		t.Fatalf("读取失败应为 unavailable/iptables_read_failed, got verdict=%q code=%q", v2, code2)
	}
	v3, code3, _, _ := hnc02Verdict(hnc02Health(true, false, true), hnc02V4Full, hnc02V6Full)
	if v3 != "unavailable" || code3 != "iptables_read_failed" {
		t.Fatalf("v6 读取失败也应 unavailable, got verdict=%q code=%q", v3, code3)
	}

	// 明确单栈(v6 不适用) + v4 有效 → 按单栈显示
	h := hnc02Health(true, true, false)
	h.iptFilterV6SkipWhy = "热点接口 wlan2 没有 IPv6 地址"
	v4, code4, label4, reason4 := hnc02Verdict(h, hnc02V4Full, hnc02V6DefaultOnly)
	if v4 != "hit" || code4 != "blacklist_v4_only" {
		t.Fatalf("明确单栈应按单栈通过, got verdict=%q code=%q label=%q", v4, code4, label4)
	}
	if !strings.Contains(label4, "仅 IPv4") || !strings.Contains(reason4, "没有 IPv6 地址") {
		t.Fatalf("单栈显示必须写明原因: label=%q reason=%q", label4, reason4)
	}
}

// HNC-02: 证据等级只标注黑名单命中, 其他裁决沿用原有语义。
func TestHNC02EvidenceOnlyForBlacklistHit(t *testing.T) {
	if got := dpEvidenceOf(hnc02Spec(), "missing_rule"); got != "" {
		t.Fatalf("非 hit 不得标注证据等级, got %q", got)
	}
	nonBL := hnc02Spec()
	nonBL.blacklisted = false
	if got := dpEvidenceOf(nonBL, "hit"); got != "" {
		t.Fatalf("非黑名单设备的 hit 不得标注 rule_ready, got %q", got)
	}
}

// HNC-02: v6 侧是否需要核验 —— 确认未启用 / 确认无 IPv6 地址才不适用, 未知一律要核验。
func TestHNC02IPv6Applicable(t *testing.T) {
	origStack, origIface := ipv6StackStateFn, ifaceHasIPv6AddrFn
	t.Cleanup(func() { ipv6StackStateFn, ifaceHasIPv6AddrFn = origStack, origIface })

	ipv6StackStateFn = func() string { return fwStackDisabled }
	if ok, why := dpIPv6Applicable("wlan2"); ok || why == "" {
		t.Fatalf("协议栈确认未启用 → v6 不适用并给出原因, got ok=%v why=%q", ok, why)
	}

	ipv6StackStateFn = func() string { return fwStackEnabled }
	ifaceHasIPv6AddrFn = func(string) (bool, bool) { return false, true }
	if ok, why := dpIPv6Applicable("wlan2"); ok || why == "" {
		t.Fatalf("热点口确认无 IPv6 地址 → v6 不适用, got ok=%v why=%q", ok, why)
	}

	ifaceHasIPv6AddrFn = func(string) (bool, bool) { return false, false }
	if ok, _ := dpIPv6Applicable("wlan2"); !ok {
		t.Fatal("读不到接口 IPv6 状态时必须按需要核验, 不能当成不适用")
	}

	ifaceHasIPv6AddrFn = func(string) (bool, bool) { return true, true }
	if ok, _ := dpIPv6Applicable("wlan2"); !ok {
		t.Fatal("接口确有 IPv6 地址 → 必须核验 v6")
	}
}

// HNC-02-1 全链路: runDataplaneVerify 读到 IPv6 只有默认链时不得把黑名单设备判成双栈 hit。
func TestHNC02RunDataplaneVerifyV6DefaultOnlyNotHit(t *testing.T) {
	origStack, origIface := ipv6StackStateFn, ifaceHasIPv6AddrFn
	t.Cleanup(func() { ipv6StackStateFn, ifaceHasIPv6AddrFn = origStack, origIface })
	ipv6StackStateFn = func() string { return fwStackEnabled }
	ifaceHasIPv6AddrFn = func(string) (bool, bool) { return true, true }

	tmp := t.TempDir()
	_ = os.MkdirAll(filepath.Join(tmp, "run"), 0o755)
	_ = os.MkdirAll(filepath.Join(tmp, "data"), 0o755)
	_ = os.WriteFile(filepath.Join(tmp, "run", "hnc_state"), []byte("ACTIVE:wlan2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "data", "rules.json"),
		[]byte(`{"blacklist": ["`+hnc02MAC+`"], "devices": {}}`), 0o644)

	env := &dpVerifyEnv{
		HNCDir:      tmp,
		UplinkIface: "ifb0",
		Now:         func() time.Time { return time.Unix(1763520100, 0) },
		ReadFile:    os.ReadFile,
		Exists:      func(p string) bool { _, err := os.Stat(p); return err == nil },
		Ifindex:     func(string) int { return 11 },
		DumpHTBNetlink: func(int) (map[string]TCClassStats, error) {
			return map[string]TCClassStats{"1:1": {ClassID: "1:1", ParentID: "root"}}, nil
		},
		RunCmd: func(_ context.Context, name string, args ...string) (string, error) {
			joined := name + " " + strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "ip6tables") && strings.Contains(joined, "-t filter -S"):
				return hnc02V6DefaultOnly, nil
			case strings.Contains(joined, "iptables") && strings.Contains(joined, "-t filter -S"):
				return hnc02V4Full, nil
			}
			return "", nil
		},
		Snaps: newDPVerifySnapshotStore(),
	}

	rep := runDataplaneVerify(env, dpVerifyOptions{})
	if len(rep.Devices) != 1 {
		t.Fatalf("应只有一台黑名单受控设备, got %d", len(rep.Devices))
	}
	d := rep.Devices[0]
	if !d.Blacklisted {
		t.Fatalf("设备应被识别为黑名单: %+v", d)
	}
	if d.Verdict == "hit" {
		t.Fatalf("IPv6 只有默认链时不得判双栈 hit: verdict=%q code=%q reason=%s", d.Verdict, d.ReasonCode, d.Reason)
	}
	if d.Verdict != "missing_rule" || d.ReasonCode != "blacklist_v6_missing" {
		t.Fatalf("应判 missing_rule/blacklist_v6_missing, got verdict=%q code=%q", d.Verdict, d.ReasonCode)
	}
	if d.Evidence != "" {
		t.Fatalf("未通过时不得标注证据等级, got %q", d.Evidence)
	}
}
