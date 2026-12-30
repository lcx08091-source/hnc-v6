//go:build linux && hnc_netns

package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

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
	for _, mode := range []string{"missing-ifb", "external-ifb", "external-ap", "owned-reset"} {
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
			up := 0
			if mode != "missing-ifb" {
				up = setup("ifb0", "ifb", mode != "external-ifb")
				if mode != "external-ifb" {
					run("tc", "qdisc add dev wlan2 handle ffff: ingress")
					run("tc", "filter add dev wlan2 parent ffff: protocol all pref 2 matchall action mirred egress redirect dev ifb0")
				}
			}
			foreign := 0
			dn, ul, stepD, stepU := "20mbit", "0", actionStepVerified, actionStepSkipped
			switch mode {
			case "external-ifb":
				foreign = up
			case "external-ap":
				foreign = down
				dn, ul, stepD, stepU = "0", "5mbit", actionStepSkipped, actionStepVerified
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
			if dn != "0" && read(down)["1:1"].RateBps != kbpsToBytesPerSec(20000) {
				t.Fatal("未执行下行目标")
			}
			if ul != "0" && read(up)["1:1"].RateBps != kbpsToBytesPerSec(5000) {
				t.Fatal("未执行上行目标")
			}
			if res := finalizeDataplaneRestore(s, dir, hnc07Iface, down); !res.OK || res.Status != actionStatusVerified {
				t.Fatalf("恢复后误报 %+v", res)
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
		})
	}
}
