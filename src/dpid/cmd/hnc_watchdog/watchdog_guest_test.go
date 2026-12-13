//go:build linux && hnc_kernel_vm

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 仅在隔离的 Linux 虚拟机中运行。驱动脚本创建两个隔离的 dummy 接口，
// 并向防火墙和 TC 后端注入可重复的故障。看门狗动作、JSON 读取、
// 能力探测、sysfs 和 RTNL 接口发现都走真实实现。
func TestWDGuestActivation(t *testing.T) {
	if os.Getenv("HNC_WD_VM") != "1" {
		t.Skip("isolated wd_guest fixture required")
	}
	line, err := os.ReadFile("/proc/cmdline")
	if err != nil || !strings.Contains(string(line), "rdinit=/init") || os.Args[0] != "/wd.test" {
		t.Fatal("refusing non-guest execution")
	}
	if !acquireLock() {
		t.Fatal("failed to claim exclusive watchdog ownership")
	}
	defer releaseLock()
	withTempOnlineAcc(t)
	withTempM4Writer(t)
	file := func(name string) string { return filepath.Join(runDir, name) }
	write := func(name, body string) {
		t.Helper()
		if err := wdWriteAtomic(file(name), []byte(body+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	hint := func(iface, ip string) {
		t.Helper()
		write("iface_detect.json", fmt.Sprintf(`{"schema":1,"ts":%d,"iface":%q,"ipv4":%q,"authoritative":true}`, time.Now().Unix(), iface, ip))
		res := probeHotspot()
		if res.err != nil || res.exitCode != 0 || res.stdout != iface+" "+ip {
			t.Fatalf("real link discovery failed: %+v", res)
		}
	}
	calls := func(name string) int {
		t.Helper()
		b, err := os.ReadFile(file("actions"))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return strings.Count(string(b), name+" ")
	}
	a, b := readPositiveIfIndex("ap6"), readPositiveIfIndex("ap7")
	if a <= 0 || b <= 0 || a == b || readState().kind != statePending {
		t.Fatal("fixture AP/state unavailable")
	}
	hint("ap6", "192.168.46.1")
	res := runAction("full_init", "ap6", "192.168.46.1", strconv.Itoa(b))
	if res.exitCode != 75 || res.stdout != "" || calls("iptables_manager.init") != 0 {
		t.Fatalf("wrong-generation init: %+v", res)
	}

	// 核心步骤失败后必须保留待办。
	// 同一代接口不能立即反复调用已出错的后端。
	write("iptables_manager.init.rc", "11")
	var cold restoreThrottle
	delay := handlePending(&cold)
	if delay != intervalRecovery || readState().kind != statePending || !pendingForGeneration("ap6", a).core() || calls("tc_manager.init") != 0 {
		t.Fatalf("failed core published an AP or started TC: delay=%v state=%+v", delay, readState())
	}
	handlePending(&cold)
	if calls("iptables_manager.init") != 1 || len(offloadWakeCh) != 0 || len(clsactWakeCh) != 0 {
		t.Fatal("failed init was replayed without backoff")
	}
	before, err := os.Stat(file("capabilities.json"))
	probe, ok := currentCapabilities("ap6")
	if err != nil || !ok || !probe.htb {
		t.Fatalf("capability probe not complete: err=%v proof=%+v", err, probe)
	}
	t.Logf("cold core failure retained, real probe ap6/%d %+v", a, probe)

	// 释放锁并重新创建重试状态，模拟看门狗重启。
	releaseLock()
	if !acquireLock() {
		t.Fatal("watchdog restart lost lease")
	}
	write("iptables_manager.init.rc", "0")
	write("whitelist_sync.rc", "14")
	var restarted restoreThrottle
	handlePending(&restarted)
	job := pendingForGeneration("ap6", a)
	if !activeGeneration("ap6", a) || job.stage != "security" || restarted.activeIfIndex != a {
		t.Fatalf("activation receipt or auxiliary marker missing: %+v", job)
	}
	after, err := os.Stat(file("capabilities.json"))
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("warm restart reprobed identical live generation")
	}
	write("whitelist_sync.rc", "0")
	var aux auxiliaryRecovery
	aux.resume(job)
	if pendingForGeneration("ap6", a).stage != "" || aux.delay != 0 || calls("tc_manager.init") != 1 || calls("iptables_manager.init") != 2 || calls("whitelist_sync") != 2 {
		t.Fatal("auxiliary recovery lost pending marker or repeated a healthy core")
	}
	if calls("hnc_offload_guard") != 0 || len(offloadWakeCh) != 1 || len(clsactWakeCh) != 1 {
		t.Fatal("offload not handed off once to Go")
	}
	t.Log("auxiliary recovery succeeded without duplicate TC, firewall or offload execution")

	// 过期的迁移请求不得清理旧热点。清理遇到锁忙时，旧热点保持 ACTIVE。
	// 新热点仅部分恢复时（退出码 8）也可能处于 ACTIVE。
	hint("ap7", "192.168.47.1")
	res = runAction("migrate", "ap6", "ap7", "192.168.47.1", strconv.Itoa(a))
	if res.exitCode != 75 || calls("tc_manager.cleanup") != 0 || !activeGeneration("ap6", a) {
		t.Fatalf("stale migration changed AP: %+v", res)
	}
	write("tc_manager.cleanup.rc", "12")
	handleActive("ap6", &restarted, &activeAux{})
	if !activeGeneration("ap6", a) || calls("tc_manager.cleanup") != 1 || calls("iptables_manager.init") != 2 {
		t.Fatal("busy retirement corrupted active AP")
	}
	write("tc_manager.cleanup.rc", "0")
	write("tc_manager.restore.rc", "8")
	var handover restoreThrottle
	handleActive("ap6", &handover, &activeAux{})
	if !activeGeneration("ap7", b) || handover.activeIfIndex != b || calls("tc_manager.cleanup") != 2 || calls("tc_manager.init") != 2 {
		t.Fatal("partial migration did not activate new generation")
	}
	if _, ok := currentCapabilities("ap6"); ok {
		t.Fatal("new probe accepted for retired AP")
	}
	if _, ok := currentCapabilities("ap7"); !ok {
		t.Fatal("new generation probe unavailable")
	}
	if res = runAction("capability_probe", "ap7"); res.err != nil || res.exitCode != 0 {
		t.Fatalf("fresh cache rejected %+v", res)
	}
	if !heartbeatTickOnce() {
		t.Fatal("heartbeat lost during real shell actions")
	}
	t.Logf("migrated ap6/%d -> ap7/%d, old probe rejected, lease and heartbeat retained", a, b)
}
