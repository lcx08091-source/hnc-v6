//go:build linux && hnc_netns

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 同时运行 Go 动作、兼容脚本和原生 Netlink 复验。仅替代防火墙和设备探测。
// user netns 不会更新已挂载的 sysfs，脚本读取从当前 netns 取得的两端编号。
func shaperCheckPoliceKernel(t *testing.T, dir string, ap, ifb int) {
	t.Helper()
	const mac = "aa:bb:cc:00:00:05"
	const ip = "192.168.43.5"
	t.Setenv("HNC_SYS_NET", filepath.Join(dir, "net"))
	t.Setenv("HNC_TEST_MODE", "1")
	put := func(file, data string) { writeFileT(t, filepath.Join(dir, file), data+"\n") }
	for _, file := range strings.Fields("apply_device_rule.sh tc_restore_plan.sh tc_ownership.sh json_set.sh json_set_batch.sh hnc_json json_guard.sh hnc_lock.sh hnc_constants.sh tc_manager.sh tc_rate_calc.sh hnc_capability_read.sh app_tree_ownership.sh hnc_env.sh") {
		b, err := os.ReadFile(filepath.Join("..", "..", "bin", file))
		if err != nil {
			t.Fatal(err)
		}
		if file == "hnc_env.sh" {
			file = "real_env.sh"
		}
		if err := os.WriteFile(filepath.Join(dir, "bin", file), b, 0700); err != nil {
			t.Fatal(err)
		}
	}
	put("bin/hnc_env.sh", "export HNC_SYS_NET=\"$HNC_DIR/net\" HNC_TEST_MODE=1 HNC_SKIP_TC_SNAPSHOT=1 HNC_SKIP_INNER_V6_SYNC=1 PATH=/usr/sbin:/usr/bin:/sbin:/bin\n. \"$HNC_DIR/bin/real_env.sh\"")
	put("bin/device_detect.sh", "echo wlan2")
	put("bin/iptables_manager.sh", "exit 0")
	put("bin/v6_sync.sh", "exit 0")
	put("net/wlan2/ifindex", strconv.Itoa(ap))
	put("net/ifb0/ifindex", strconv.Itoa(ifb))
	put("data/rules.json", "{\"devices\":{\"aa:bb:cc:00:00:05\":{\"ip\":\"192.168.43.5\",\"mark_id\":5}}}")
	put("data/devices.json", "{\"aa:bb:cc:00:00:05\":{\"ip\":\"192.168.43.5\",\"iface\":\"wlan2\",\"online\":true}}")
	put("run/capabilities.json", fmt.Sprintf("{\"schema\":2,\"probe_complete\":true,\"probe_iface\":\"wlan2\",\"probe_ifindex\":%d,\"generated_at\":%d,\"tc_htb\":true,\"tc_netem\":true,\"ifb_supported\":true,\"uplink_supported\":false,\"uplink_police_supported\":true,\"uplink_mode\":\"police\"}", ap, time.Now().Unix()))
	prev := nlEnsureFWBaseHooksFn
	t.Cleanup(func() { nlEnsureFWBaseHooksFn = prev })
	nlEnsureFWBaseHooksFn = func() bool { return false }
	for _, down := range []string{"10mbit", "0"} {
		r := actionRuleSet(dir, map[string]string{"mac": mac, "rate_down": down, "rate_up": "2mbit"})
		t.Logf("down=%s up=2mbit AP=%d IFB=%d result=%+v", down, ap, ifb, r)
		if !r.OK || r.Steps["readback"] != actionStepVerified {
			b, _ := os.ReadFile(filepath.Join(dir, "logs", "apply.log"))
			t.Fatalf("未确认真实 police %s", b)
		}
		if err := checkDevicePolice(dir, "wlan2", mac, ip, 5, 250000); err != nil {
			t.Fatal(err)
		}
		if r := scriptClearLimit(dir, mac); !r.OK {
			t.Fatalf("不可立即解除 %+v", r)
		}
		if err := checkDevicePolice(dir, "wlan2", mac, ip, 5, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); !os.IsNotExist(err) {
			t.Fatal("清除遗漏待办")
		}
		if cur, e := net.InterfaceByName("ifb0"); e != nil || cur.Index != ifb {
			t.Fatal("误删原 IFB")
		}
	}
}

// 真实动作入口、真实内核根和读回。仅可在外层创建的临时空网络命名空间中运行。
func TestRC2ShaperDirectionKernel(t *testing.T) {
	host := os.Getenv("HNC_HOST_NET")
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil || !strings.HasPrefix(host, "net:[") || host == self {
		t.Fatal("需要独立网络命名空间")
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatalf("仅可在空白 netns 运行 %v %v", links, err)
	}
	for _, mode := range []string{"missing-ifb", "external-ifb", "external-ap", "owned-reset", "multi", "police"} {
		t.Run(mode, func(t *testing.T) {
			run := func(name, args string) {
				t.Helper()
				if out, e := exec.Command(name, strings.Fields(args)...).CombinedOutput(); e != nil {
					t.Fatalf("%s %s %s %v", name, args, out, e)
				}
			}
			dir := hnc07Env(t, false, "0", "0")
			s := &server{hncDir: dir}
			t.Cleanup(func() { rootShaperArbiterRegistry.Delete(s); InvalidateDataplaneReconcileNative(dir, "") })
			setup := func(dev, kind string, ours bool) int {
				run("ip", "link add "+dev+" type "+kind)
				t.Cleanup(func() { run("ip", "link del "+dev) })
				run("ip", "link set "+dev+" up")
				link, err := net.InterfaceByName(dev)
				if err != nil {
					t.Fatal(err)
				}
				rate := "100mbit"
				if ours {
					rate = "1000mbit"
					if dev == "ifb0" {
						writeFileT(t, filepath.Join(dir, "run", "tc_ifb_root_ifb0"), strconv.Itoa(link.Index))
					} else {
						writeFileT(t, filepath.Join(dir, "run", "tc_ifindex_"+dev), strconv.Itoa(link.Index))
						writeFileT(t, filepath.Join(dir, "run", "tc_root_owned_"+dev), dev)
					}
				}
				run("tc", "qdisc add dev "+dev+" root handle 1: htb default 9999")
				run("tc", "class add dev "+dev+" parent 1: classid 1:1 htb rate "+rate+" ceil "+rate+" burst 200k cburst 200k")
				run("tc", "class add dev "+dev+" parent 1:1 classid 1:9999 htb rate "+rate+" ceil "+rate+" burst 200k cburst 200k quantum 200000")
				return link.Index
			}
			read := func(idx int) map[string]HTBClassStat {
				t.Helper()
				cs, e := nlDumpClassesForRuleFn(idx)
				if e != nil {
					t.Fatal(e)
				}
				return cs
			}
			down := setup(hnc07Iface, "dummy", mode != "external-ap")
			run("ip", "addr add 192.168.43.1/24 dev wlan2")
			up := 0
			if mode != "missing-ifb" {
				up = setup("ifb0", "ifb", mode != "external-ifb")
				if mode == "police" {
					shaperCheckPoliceKernel(t, dir, down, up)
					return
				}
				if mode != "external-ifb" {
					run("tc", "qdisc add dev wlan2 handle ffff: ingress")
					run("tc", "filter add dev wlan2 parent ffff: protocol all pref 2 matchall action mirred egress redirect dev ifb0")
				}
			}
			foreign, secondary := 0, 0
			dn, ul, stepD, stepU := "20mbit", "0", actionStepVerified, actionStepSkipped
			switch mode {
			case "external-ifb":
				foreign = up
			case "external-ap":
				foreign = down
				dn, ul, stepD, stepU = "0", "5mbit", actionStepSkipped, actionStepVerified
			case "multi":
				secondary = setup("wlan3", "dummy", true)
				run("ip", "addr add 192.168.44.1/24 dev wlan3")
				run("tc", "qdisc add dev wlan3 handle ffff: ingress")
				run("tc", "filter add dev wlan3 parent ffff: protocol ip pref 2 u32 match u32 0 0 action mirred egress redirect dev ifb0")
				run("tc", "filter add dev wlan3 parent ffff: protocol ipv6 pref 3 u32 match u32 0 0 action mirred egress redirect dev ifb0")
				fallthrough
			case "owned-reset":
				ul, stepU = "5mbit", actionStepVerified
			}
			var before map[string]HTBClassStat
			if foreign > 0 {
				before = read(foreign)
			}
			check := func(r actionResp) {
				t.Helper()
				if !r.OK || r.Status != actionStatusVerified || r.Steps["down"] != stepD || r.Steps["up"] != stepU {
					t.Fatalf("方向回执错误 %+v", r)
				}
				if foreign > 0 {
					after := read(foreign)
					if len(before) != len(after) {
						t.Fatal("第三方类数发生变化")
					}
					for key, c := range before {
						if !htbTermsMatch(c, after[key]) {
							t.Fatalf("误改第三方的 %s", key)
						}
					}
				}
			}
			set := func(d, u string) actionResp {
				return actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": d, "rate_up": u})
			}
			check(set(dn, ul))
			if secondary > 0 {
				d1, d2 := read(down)["1:1"], read(secondary)["1:1"]
				if d1.RateBps != d2.RateBps || d1.CeilBps+d2.CeilBps != kbpsToBytesPerSec(20000) {
					t.Fatalf("双口未共享总额 %v %v", d1, d2)
				}
			} else if dn != "0" && read(down)["1:1"].RateBps != kbpsToBytesPerSec(20000) {
				t.Fatal("未执行下行目标")
			}
			if ul != "0" && read(up)["1:1"].RateBps != kbpsToBytesPerSec(5000) {
				t.Fatal("未执行上行目标")
			}
			if res := finalizeDataplaneRestore(s, dir, hnc07Iface, down); !res.OK || res.Status != actionStatusVerified {
				t.Fatalf("恢复后误报 %+v", res)
			}
			if secondary > 0 {
				if read(secondary)["1:1"].RateBps != kbpsToBytesPerSec(10000) {
					t.Fatal("恢复缺少第二个 Wi-Fi 口")
				}
				run("tc", "filter del dev wlan3 parent ffff: protocol ip pref 2 u32")
				run("tc", "filter add dev wlan3 parent ffff: protocol ip pref 2 u32 match ip src 192.168.44.8/32 action mirred egress redirect dev ifb0")
				if r, e := s.shaperArbiter().inspectApplied(hnc07Iface); e == nil || r.Status == actionStatusVerified {
					t.Fatal("只匹配单一来源的入口不应核验通过")
				}
				r := set(dn, ul)
				if !r.OK || r.Status != actionStatusPartial || r.Steps["up"] != actionStepPartial || !strings.Contains(r.Detail, "wlan3") {
					t.Fatalf("未报告次口缺失 %+v", r)
				}
			}
			if mode == "owned-reset" {
				check(set("20mbit", "0"))
				if read(up)["1:1"].RateBps != DefaultHTBRootRateBps {
					t.Fatal("旧上行没有撤限")
				}
				run("tc", "class change dev ifb0 parent 1: classid 1:1 htb rate 100mbit ceil 100mbit")
				if _, e := s.shaperArbiter().inspectApplied(hnc07Iface); e == nil {
					t.Fatal("已参与复位的方向后验未发现异常")
				}
			}
			check(actionGlobalShaperSet(s, map[string]string{"enabled": "false"}))
			if secondary > 0 && read(secondary)["1:1"].RateBps != DefaultHTBRootRateBps {
				t.Fatal("撤销总量时遗漏第二个 Wi-Fi 口")
			}
		})
	}
}
