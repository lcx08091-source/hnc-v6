package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// HNC-01 回归: 防火墙分表提交后可能误报成功。
//
// 复现条件(交接清单): 整包失败时 pipeRestoreTablesIsolated 分别返回 mangleOK / filterOK / anyOK,
// 设备写入路径只检查 anyOK —— 打标表成功而过滤表失败时, 拉黑仍返回 blacklisted。
// 这里用真实的提交逻辑(nativePipeRestoreExecFn / nlResolveRestoreBinFn / nativeIptCmdRunner 替身),
// 不用 nlFirewallCommitFn 整体替身, 保证测的是接线而不是零件。

const hnc01MAC = "aa:bb:cc:dd:ee:05"

// hnc01Env 准备原生路径环境 + 常用替身, 返回恢复函数。
func hnc01Env(t *testing.T) string {
	t.Helper()
	dir := setupNativeTierTestEnv(t, "wlan2")

	// 仅本组故障注入隔离提交逻辑。读回和邻居故障另由 TestDeviceFW620 使用状态表覆盖。
	verify, collect := nlVerifyDeviceTableFn, nativeCollectDevIPv6Fn
	t.Cleanup(func() { nlVerifyDeviceTableFn, nativeCollectDevIPv6Fn = verify, collect })
	nlVerifyDeviceTableFn = func(string, string, []byte) error { return nil }
	nativeCollectDevIPv6Fn = func(string, string, string) []string { return nil }
	origPipe := nativePipeRestoreExecFn
	origResolve := nlResolveRestoreBinFn
	origEnsure := nlEnsureFWBaseHooksFn
	origIpt := nativeIptCmdRunner
	origV6 := ipv6StackStateFn
	origIfaceV6 := ifaceHasIPv6AddrFn
	origDelay := fwCompensateDelayFn
	t.Cleanup(func() {
		waitFirewallCompensationIdle()
		nativePipeRestoreExecFn = origPipe
		nlResolveRestoreBinFn = origResolve
		nlEnsureFWBaseHooksFn = origEnsure
		nativeIptCmdRunner = origIpt
		ipv6StackStateFn = origV6
		ifaceHasIPv6AddrFn = origIfaceV6
		fwCompensateDelayFn = origDelay
	})

	nlResolveRestoreBinFn = func(name string) string { return "/system/bin/" + name }
	nlEnsureFWBaseHooksFn = func() bool { return true }
	ipv6StackStateFn = func() string { return fwStackDisabled }
	ifaceHasIPv6AddrFn = func(string) (bool, bool) { return false, true }
	fwCompensateDelayFn = func(int) time.Duration { return 0 }
	nativePipeRestoreExecFn = func(string, []string, []byte, time.Duration) error { return nil }
	nativeIptCmdRunner = func(string, ...string) (string, error) { return "", errors.New("no iptables in test") }
	return dir
}

// HNC-01-1: IPv4 mangle 成功、filter 失败 → 拉黑不得全成功, 且必须回滚持久化黑名单。
func TestHNC01BlacklistRequiresFilterNotAnyOK(t *testing.T) {
	dir := hnc01Env(t)
	nativePipeRestoreExecFn = func(_ string, _ []string, data []byte, _ time.Duration) error {
		if strings.Contains(string(data), "*filter") {
			return errors.New("kernel filter table broken")
		}
		return nil
	}

	res := tryNativeBlacklistSetEx(dir, hnc01MAC, true)
	if res.OK {
		t.Fatalf("filter 失败时拉黑不得报成功: %+v", res)
	}
	if !res.RolledBack {
		t.Fatalf("必需步骤全失败 → 必须回滚持久化状态: %+v", res)
	}
	if res.Commit.V4Filter.State != actionStepFailed || res.Commit.V4Mangle.State != actionStepApplied {
		t.Fatalf("应逐表报告 mangle=applied / filter=failed, got %+v", res.Commit.steps())
	}
	if rulesStore.IsBlacklisted(dir, hnc01MAC) {
		t.Fatal("必需步骤全失败时不得留下黑名单持久化状态")
	}
	if len(res.Missing) == 0 || res.Missing[0] != "v4_filter" {
		t.Fatalf("必须报告未完成方向 v4_filter, got %v", res.Missing)
	}
}

// HNC-01-1: 反向组合(mangle 失败、filter 成功)→ 依赖打标的限速不得全成功, 拉黑仍然可以。
func TestHNC01RateLimitRequiresMangleNotAnyOK(t *testing.T) {
	dir := hnc01Env(t)
	nativePipeRestoreExecFn = func(_ string, _ []string, data []byte, _ time.Duration) error {
		if strings.Contains(string(data), "*mangle") {
			return errors.New("kernel mangle table broken")
		}
		return nil
	}

	if err := pipeFirewallOnly(dir, "wlan2", hnc01MAC, "192.168.43.55", 5, true, false); err == nil {
		t.Fatal("依赖打标的限速在 mangle 失败时不得报成功")
	}
	if err := pipeFirewallOnly(dir, "wlan2", hnc01MAC, "192.168.43.55", 5, false, true); err != nil {
		t.Fatalf("同一次提交里 filter 成功 → 拉黑路径应可用, got %v", err)
	}
}

// HNC-01-2: IPv6 已启用且两次提交都失败 → 保留 v4 保护 + 报部分完成 + 有界补偿;
// 明确无 IPv6 → 整项成功, v6 侧标为不适用。
func TestHNC01IPv6EnabledFailureVsNoIPv6(t *testing.T) {
	dir := hnc01Env(t)
	ipv6StackStateFn = func() string { return fwStackEnabled }
	ifaceHasIPv6AddrFn = func(string) (bool, bool) { return true, true }
	nativePipeRestoreExecFn = func(bin string, _ []string, _ []byte, _ time.Duration) error {
		if strings.Contains(bin, "ip6tables") {
			return errors.New("ip6tables-restore: commit failed")
		}
		return nil
	}

	res := tryNativeBlacklistSetEx(dir, hnc01MAC, true)
	if res.OK {
		t.Fatalf("v6 两次提交都失败时不得报完整成功: %+v", res)
	}
	if !res.Partial || res.RolledBack {
		t.Fatalf("v4 已生效 + v6 失败 → 必须保留成功侧并报部分完成: %+v", res)
	}
	if res.Commit.V6Filter.State != actionStepFailed {
		t.Fatalf("v6 侧应报 failed, got %+v", res.Commit.steps())
	}
	if !rulesStore.IsBlacklisted(dir, hnc01MAC) {
		t.Fatal("v4 保护已生效 → 持久化黑名单必须保留")
	}
	waitFirewallCompensationIdle()

	// 明确无 IPv6: v6 侧不适用, 整项成功。
	ipv6StackStateFn = func() string { return fwStackDisabled }
	mac2 := "aa:bb:cc:dd:ee:06"
	res2 := tryNativeBlacklistSetEx(dir, mac2, true)
	if !res2.OK {
		t.Fatalf("确认无 IPv6 时 v4 生效即应成功: %+v", res2)
	}
	if res2.Commit.V6Filter.State != actionStepNotApplicable || res2.Commit.V6Mangle.State != actionStepNotApplicable {
		t.Fatalf("v6 侧应标为 not_applicable, got %+v", res2.Commit.steps())
	}
}

// HNC-01-2: REJECT 目标缺失时自动降级 DROP, 降级成功应通过。
func TestHNC01RejectFallbackToDropStillSucceeds(t *testing.T) {
	dir := hnc01Env(t)
	nativePipeRestoreExecFn = func(_ string, _ []string, data []byte, _ time.Duration) error {
		if strings.Contains(string(data), "REJECT") {
			return errors.New("iptables-restore: line 3 failed (Couldn't load target `REJECT':No such file or directory)")
		}
		return nil
	}
	if err := pipeFirewallOnly(dir, "wlan2", hnc01MAC, "192.168.43.55", 0, false, true); err != nil {
		t.Fatalf("REJECT→DROP 降级成功后应通过, got %v", err)
	}
}

// HNC-01-3: 原生失败 + Shell 也失败 → API 必须报错, 配置不得留下黑名单。
func TestHNC01NativeAndShellBothFailReportsError(t *testing.T) {
	dir := hnc01Env(t)
	nativePipeRestoreExecFn = func(string, []string, []byte, time.Duration) error {
		return errors.New("restore broken")
	}
	// Shell 回退同样失败
	_ = os.WriteFile(filepath.Join(dir, "bin", "apply_device_rule.sh"),
		[]byte("#!/bin/sh\necho 'bl_add failed' >&2\nexit 1\n"), 0o755)

	resp := actionBLAdd(dir, map[string]string{"mac": hnc01MAC})
	if resp.OK {
		t.Fatalf("原生与 Shell 都失败时不得报成功: %+v", resp)
	}
	if resp.Error != "apply failed" {
		t.Fatalf("应报 apply failed, got %+v", resp)
	}
	if rulesStore.IsBlacklisted(dir, hnc01MAC) {
		t.Fatal("失败后不得留下黑名单持久化状态")
	}
}

// HNC-01-3: Shell 回退 rc=0 但内核读回没有阻断 → 不能报完整成功。
func TestHNC01ShellFallbackVerifiedByReadback(t *testing.T) {
	dir := hnc01Env(t)
	// 原生路径整体失败 → 走 Shell
	nativePipeRestoreExecFn = func(string, []string, []byte, time.Duration) error {
		return errors.New("restore broken")
	}
	_ = os.WriteFile(filepath.Join(dir, "bin", "apply_device_rule.sh"),
		[]byte("#!/bin/sh\nexit 0\n"), 0o755)
	// 读回: 只有默认链, 没有 HNC_CTRL 阻断
	nativeIptCmdRunner = func(bin string, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "-t filter -S") {
			return "-P FORWARD ACCEPT\n", nil
		}
		return "", nil
	}

	resp := actionBLAdd(dir, map[string]string{"mac": hnc01MAC})
	if resp.OK {
		t.Fatalf("Shell rc=0 但内核没有阻断规则 → 不得报成功: %+v", resp)
	}
	if resp.Status != actionStatusFailed && resp.Status != actionStatusPartial {
		t.Fatalf("应报 failed/partial, got %+v", resp)
	}
	if resp.stepState("v4_block") != actionStepFailed {
		t.Fatalf("v4 读回应报 failed, got %+v", resp.Steps)
	}
}

// HNC-01-3: 读回确认已挂接且全量阻断 → status=verified。
func TestHNC01ReadbackVerifiedReportsVerified(t *testing.T) {
	dir := hnc01Env(t)
	nativeIptCmdRunner = func(bin string, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "-t filter -S") {
			return "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n" +
				"-A HNC_CTRL -m mac --mac-source " + hnc01MAC + " -j DROP\n", nil
		}
		return "", nil
	}
	resp := actionBLAdd(dir, map[string]string{"mac": hnc01MAC})
	if !resp.OK {
		t.Fatalf("读回确认阻断生效时应成功: %+v", resp)
	}
	if resp.Status != actionStatusVerified || resp.stepState("v4_block") != actionStepVerified {
		t.Fatalf("应报 verified, got status=%q steps=%+v", resp.Status, resp.Steps)
	}
}

// HNC-01 / HNC-02 共用: 规则行解析必须识别「有效的全量阻断」。
func TestHNC01BlockVerdictParser(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:66"
	cases := []struct {
		name string
		dump string
		want bool
	}{
		{"挂接 + 全量阻断", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + mac + " -j DROP\n", true},
		{"大写 MAC", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source AA:BB:CC:DD:EE:66 -j DROP\n", true},
		{"REJECT 也算阻断", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + mac + " -j REJECT --reject-with tcp-reset\n", true},
		{"链未挂接", "-N HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + mac + " -j DROP\n", false},
		{"只有默认链(整条链缺失)", "-P FORWARD ACCEPT\n-A FORWARD -j ACCEPT\n", false},
		{"MAC 只在其他链", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_OTHER -m mac --mac-source " + mac + " -j DROP\n", false},
		{"只有 ACCEPT", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + mac + " -j ACCEPT\n", false},
		{"仅阻断一个协议", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + mac + " -p tcp -j DROP\n", false},
		{"仅阻断 443", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + mac + " -p udp --dport 443 -j DROP\n", false},
		{"MAC 只出现在注释", "-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m comment --comment \"blocked " + mac + "\" -j DROP\n", false},
	}
	for _, c := range cases {
		v := parseFWBlockVerdict(c.dump, mac)
		if v.Effective() != c.want {
			t.Errorf("%s: Effective()=%v want %v (verdict=%+v)", c.name, v.Effective(), c.want, v)
		}
	}
	// 仅阻断一个协议时必须能区分出「部分阻断」, 不能当成全量。
	partial := parseFWBlockVerdict("-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source "+mac+" -p tcp -j DROP\n", mac)
	if !partial.PartialBlock || partial.FullBlock {
		t.Fatalf("受限阻断应记为 PartialBlock: %+v", partial)
	}
}

// HNC-01: 分表结果必须逐表给出, 且 anyOK 不等于「本次操作已满足」。
func TestHNC01SubmitFirewallStackPerTableStates(t *testing.T) {
	orig := nativePipeRestoreExecFn
	t.Cleanup(func() { nativePipeRestoreExecFn = orig })
	nativePipeRestoreExecFn = func(_ string, _ []string, data []byte, _ time.Duration) error {
		if strings.Contains(string(data), "*filter") {
			return errors.New("filter broken")
		}
		return nil
	}
	payload := []byte("*mangle\n:HNC_MARK - [0:0]\nCOMMIT\n*filter\n:HNC_CTRL - [0:0]\nCOMMIT\n")
	s := submitFirewallStack("/system/bin/iptables-restore", payload)
	if s.Mangle.State != actionStepApplied || s.Filter.State != actionStepFailed {
		t.Fatalf("应逐表给出 applied/failed, got %+v", s)
	}
	if !s.WholeOK && s.Mangle.State != actionStepApplied {
		t.Fatalf("分表容错必须保留成功侧")
	}
	// 二进制缺失 → unsupported(不是 failed, 也不是正常)
	missing := submitFirewallStack("", payload)
	if missing.Mangle.State != actionStepUnsupported || missing.Filter.State != actionStepUnsupported {
		t.Fatalf("缺二进制应报 unsupported, got %+v", missing)
	}
}
