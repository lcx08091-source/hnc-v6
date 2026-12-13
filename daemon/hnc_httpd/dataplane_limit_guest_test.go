//go:build linux && hnc_kernel_vm

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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
}
