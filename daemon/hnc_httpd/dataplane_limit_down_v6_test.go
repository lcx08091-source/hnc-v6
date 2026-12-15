//go:build linux || android

package main

import (
	"fmt"
	"net"
	"os"
	"slices"
	"testing"
	"time"
)

// 复用只模拟设备类和地址过滤器的测试内核，不提供 IPv6 fw 兜底。
// 不能将 IPv4 回执或异步 v6_sync 当作当下 IPv6 已生效。
func limitDownFixture620(t *testing.T, ifb bool) (*hnc08Kernel, string) {
	t.Helper()
	dir := setupNativeTierTestEnv(t, hnc08Iface)
	k := newHNC08Kernel()
	if !ifb {
		delete(k.idx, "ifb0")
	}
	hnc08Install(t, k)
	hnc08Online(t, dir)
	nativeSideEffectBarrier(t, dir)
	nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{limitTestIPv6} }
	return k, dir
}

func TestLimitDownV6Verified620(t *testing.T) {
	for _, mode := range []string{"first", "no-ifb", "ipv4-only", "ipv6-only", "degraded", "dual-to-down"} {
		t.Run(mode, func(t *testing.T) {
			ifb := mode == "first" || mode == "dual-to-down"
			k, dir := limitDownFixture620(t, ifb)
			req := map[string]string{"mac": hnc08MAC, "rate_down": "10mbit", "rate_up": "0"}
			want := []string{limitTestIPv6}
			switch mode {
			case "ipv4-only":
				nativeCollectDevIPv6Fn = func(string, string, string) []string { return nil }
				want = nil
			case "ipv6-only":
				limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"online":true}}`, hnc08MAC))
			case "degraded":
				writeFileT(t, dir+"/run/capabilities.json", `{"uplink_supported":false}`)
				req["rate_up"] = "2mbit"
			case "dual-to-down":
				const old = "2001:db8:1::4"
				nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{old} }
				if r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5"); !r.OK || !r.Verified {
					t.Fatal(r)
				}
				installLimitIPv6Probe(t, func() map[string][]net.IP {
					return map[string][]net.IP{hnc08MAC: {net.ParseIP(limitTestIPv6)}, "02:5a:00:00:00:79": {net.ParseIP(old)}}
				})
			}
			for range 2 {
				r := actionRuleSet(dir, req)
				if !r.OK || r.Steps["readback"] != actionStepVerified {
					t.Fatalf("下行未核验 %+v", r)
				}
				dm, _, err := rulesStore.GetDeviceMap(dir, hnc08MAC)
				if err != nil || anyToRuleInt(dm["up_mbps"]) != 0 {
					t.Fatalf("保存上行 %v %v", dm, err)
				}
				if mode == "degraded" && (r.Status != actionStatusPartial || r.Steps["up"] != actionStepUnsupported || anyToRuleInt(dm["limit_target_up_mbps"]) != 2) {
					t.Fatalf("丢失降级目标 %v %+v", dm, r)
				}
				minor := hnc08Minor(t, anyToRuleInt(dm["mark_id"]))
				if !slices.Equal(k.downlinkV6[minor], want) || len(k.uplinkV6[minor]) != 0 || k.rates[hnc08Up][minor] != 0 || k.rates[hnc08Down][minor] != hnc08Bps(t, "10") {
					t.Fatalf("错误回执 %+v，下载地址 %v，上传地址 %v", r, k.downlinkV6[minor], k.uplinkV6[minor])
				}
			}
			if r := tryNativeRuleClearEx(dir, hnc08MAC); !r.OK || !r.Verified || len(k.downlinkV6) != 0 {
				t.Fatalf("下行清理失败 %+v %v", r, k.downlinkV6)
			}
			if !ifb && k.countDeletes(hnc08Up)+k.countUpserts(hnc08Up) > 0 {
				t.Fatal("无 IFB 却写入上行")
			}
		})
	}
}

func TestLimitDownV6Readback620(t *testing.T) {
	for _, mode := range []string{"ack-only", "changed-owner", "conflict", "first-address", "grace-only"} {
		t.Run(mode, func(t *testing.T) {
			k, dir := limitDownFixture620(t, false)
			switch mode {
			case "first-address":
				nativeCollectDevIPv6Fn = func(string, string, string) []string { return nil }
				k.upsertHook = func(_ int, _ hnc08Call) error {
					nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{limitTestIPv6} }
					return nil
				}
			case "grace-only":
				limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"online":true}}`, hnc08MAC))
				t.Setenv("HNC_V6_GRACE", "300")
				mid, err := rulesStore.AllocMarkID(dir, hnc08MAC)
				if err != nil {
					t.Fatal(err)
				}
				if err := writeNativeV6SyncSnapshot(dir, hnc08Iface, hnc08MAC, mid, false, []string{limitTestIPv6}, int64(bootUptime()/time.Second), hnc08Down, 0); err != nil {
					t.Fatal(err)
				}
			case "conflict":
				k.downlinkV6[hnc08Minor(t, 8)] = []string{limitTestIPv6}
			}
			sync := limitSyncV6Fn
			limitSyncV6Fn = func(d string, idx, mid int, ips []string, up bool, guard func() error) error {
				if up || idx != hnc08Down {
					t.Fatal("错误方向")
				}
				if mode == "ack-only" {
					return nil
				}
				err := sync(d, idx, mid, ips, up, guard)
				if mode == "changed-owner" || mode == "grace-only" {
					nativeCollectDevIPv6Fn = func(string, string, string) []string { return nil }
				}
				return err
			}
			r := tryNativeRuleSetEx(dir, hnc08MAC, "10", "0")
			if r.OK || len(k.rates[hnc08Down]) != 1 || mode == "conflict" && k.countUpserts(0) != 0 {
				t.Fatalf("错误宣告成功或修改冲突设备 %+v %v", r, k.rates)
			}
			if mode == "conflict" && !slices.Equal(k.downlinkV6[hnc08Minor(t, 8)], []string{limitTestIPv6}) {
				t.Fatal("冲突设备的规则被改写")
			}
		})
	}
}

func TestLimitDownV6UndoClear620(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprint(changed), func(t *testing.T) {
			k, dir := limitDownFixture620(t, false)
			mid := hnc08Seed(t, dir, "10", "0")
			minor := hnc08Minor(t, mid)
			k.put(hnc08Down, minor, hnc08Bps(t, "10"))
			k.downlinkV6[minor] = []string{limitTestIPv6}
			k.delHook = func(_ int, c hnc08Call) error {
				hnc08Seed(t, dir, "8", "0")
				if changed {
					nativeCollectDevIPv6Fn = func(string, string, string) []string { return nil }
				}
				return nil
			}
			r := tryNativeRuleClearEx(dir, hnc08MAC)
			if r.OK || !r.PendingRepair {
				t.Fatal(r)
			}
			if _, err := os.Stat(limitRepairPath(dir, mid)); err != nil {
				t.Fatal(err)
			}
			if changed {
				if r.Verified || len(k.downlinkV6[minor]) > 0 {
					t.Fatalf("错误恢复已换主地址 %+v", r)
				}
			} else if !r.Verified || !slices.Equal(k.downlinkV6[minor], []string{limitTestIPv6}) {
				t.Fatalf("下行地址未补回 %+v", r)
			}
		})
	}
}

func TestLimitDownV6Grace620(t *testing.T) {
	k, dir := limitDownFixture620(t, false)
	mid := hnc08Seed(t, dir, "10", "0")
	minor := hnc08Minor(t, mid)
	k.put(hnc08Down, minor, hnc08Bps(t, "10"))
	const old = "2001:db8:1::4"
	t.Setenv("HNC_V6_GRACE", "300")
	for _, idx := range []int{hnc08Down, hnc08NewIf} {
		if err := writeNativeV6SyncSnapshot(dir, hnc08Iface, hnc08MAC, mid, false, []string{old}, int64(bootUptime()/time.Second), idx, 0); err != nil {
			t.Fatal(err)
		}
		want := []string{limitTestIPv6}
		if idx == hnc08Down {
			want = []string{old, limitTestIPv6}
		}
		r := tryNativeRuleSetEx(dir, hnc08MAC, "12", "0")
		if !r.OK || !slices.Equal(k.downlinkV6[minor], want) {
			t.Fatalf("%+v want %v got %v", r, want, k.downlinkV6[minor])
		}
	}
}

func TestLimitDownV6ScriptReadback620(t *testing.T) {
	k, dir := limitDownFixture620(t, false)
	mid := hnc08Seed(t, dir, "10", "0")
	minor := hnc08Minor(t, mid)
	k.put(hnc08Down, minor, hnc08Bps(t, "10"))
	if ok, why := verifyDeviceLimitApplied(dir, hnc08MAC, "10", "0"); ok {
		t.Fatalf("脚本实态缺少下行地址仍然核验成功 %s", why)
	}
	k.downlinkV6[minor] = []string{limitTestIPv6}
	if ok, why := verifyDeviceLimitApplied(dir, hnc08MAC, "10", "0"); !ok {
		t.Fatalf("分类齐全却未通过 %s", why)
	}
}

func TestLimitDownV6FailedDirection620(t *testing.T) {
	for _, failed := range []string{limitStepDown, limitStepUp} {
		t.Run(failed, func(t *testing.T) {
			_, dir := limitDownFixture620(t, true)
			sync := limitSyncV6Fn
			limitSyncV6Fn = func(d string, idx, mid int, ips []string, up bool, guard func() error) error {
				if up == (failed == limitStepUp) {
					return nil // 仅回 ACK，模拟该方向写入未生效。
				}
				return sync(d, idx, mid, ips, up, guard)
			}
			r := tryNativeRuleSetEx(dir, hnc08MAC, "10", "2")
			if r.OK || r.Steps[failed] != actionStepFailed {
				t.Fatalf("未识别 %s 分类回读失败 %+v", failed, r)
			}
		})
	}
}
