//go:build linux || android

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hnc.io/dpid/neigh"
)

const secondaryLimitIP = "192.168.44.88"

func secondaryLimitEnv(t *testing.T) (*hnc08Kernel, string, uint16) {
	t.Helper()
	k, dir, minor := hnc08Env(t)
	k.idx["wlan3"] = 15
	k.put(15, 1, DefaultHTBRootRateBps)
	for _, link := range []struct {
		name string
		idx  int
	}{{hnc08Iface, hnc08Down}, {"wlan3", 15}} {
		mockScriptExit(t, dir, "tc_ifindex_"+link.name, fmt.Sprintln(link.idx))
		mockScriptExit(t, dir, "tc_root_owned_"+link.name, link.name+"\n")
	}
	orig, dump4 := v6CollectProbeInputsFn, neighDumpIfFn
	t.Cleanup(func() { v6CollectProbeInputsFn, neighDumpIfFn = orig, dump4 })
	neighDumpIfFn = func(int) ([]neigh.Entry, error) { return nil, nil }
	v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput {
		return []V6IfaceProbeInput{
			{Name: hnc08Iface, Ifindex: hnc08Down, OperUp: true, IPv4CIDRs: []string{"192.168.43.1/24"}},
			{Name: "wlan3", Ifindex: 15, OperUp: true, IPv4CIDRs: []string{"192.168.44.1/24"}},
		}
	}
	owner, ingress, filters := nlLimitRootOwnedFn, nlReadIngressFiltersFn, limitRootFiltersFn
	nlLimitRootOwnedFn = func(dir, name string, idx int) bool {
		if name == "wlan3" {
			return matchesHTBMarker(dir, name, idx, 0xffffffff)
		}
		return owner(dir, name, idx)
	}
	nlReadIngressFiltersFn = func(idx int) ([]tcIngressFilter, error) {
		if idx == 15 {
			idx = hnc08Down
		}
		return ingress(idx)
	}
	limitRootFiltersFn = func(idx int) ([]deviceRootFilter, error) {
		if idx == 15 {
			return nil, nil
		}
		return filters(idx)
	}
	limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"iface":"wlan3","online":true,"ip":%q}}`, hnc08MAC, secondaryLimitIP))
	return k, dir, minor
}

func TestLimitSecondaryDownstream(t *testing.T) {
	for _, mode := range []string{"manual", "pending", "readback"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, minor := secondaryLimitEnv(t)
			switch mode {
			case "manual":
				r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "12mbit", "rate_up": "3mbit"})
				if !r.OK || r.Status != actionStatusApplied || r.Steps["readback"] != actionStepVerified {
					t.Fatalf("附加口限速未核验 %+v", r)
				}
			case "pending":
				if err := rulesStore.SetDeviceField(dir, hnc08MAC, "limit_pending_sync", true); err != nil {
					t.Fatal(err)
				}
				if n := syncPendingOnlineDeviceLimits(dir); n != 1 {
					t.Fatalf("附加口补挂 %d 台，期望 1 台", n)
				}
				if n := syncPendingOnlineDeviceLimits(dir); n != 0 {
					t.Fatalf("重复补挂 %d 台", n)
				}
			case "readback":
				k.put(15, minor, hnc08Bps(t, "10"))
				k.uplinkV4[minor] = secondaryLimitIP
				path := scriptLimitPath{iface: "wlan3", idx: 15, ifb: hnc08Up, mode: "full"}
				if ok, why := verifyDeviceLimitApplied(dir, hnc08MAC, "10", "2", path); !ok {
					t.Fatalf("附加口脚本回执被拒绝 %s", why)
				}
				path.idx++
				if ok, _ := verifyDeviceLimitApplied(dir, hnc08MAC, "10", "2", path); ok {
					t.Fatal("接受了换代后的脚本回执")
				}
				return
			}
			checkSchedule(t, dir, false, "")
			down, up := hnc08Cfg(t, dir)
			gotDown, _ := k.rate(15, minor)
			gotUp, _ := k.rate(hnc08Up, minor)
			if gotDown != hnc08Bps(t, down) || gotUp != hnc08Bps(t, up) || k.uplinkV4[minor] != secondaryLimitIP || k.countUpserts(hnc08Down) != 0 {
				t.Fatalf("设备口或 IFB 归属错误 %v %v", k.upserts, k.uplinkV4)
			}
		})
	}
}

func TestLimitSecondaryUnconfirmed(t *testing.T) {
	for _, mode := range []string{"expired", "offline", "duplicate", "missing-port", "lost-owner", "new-link", "upstream"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := secondaryLimitEnv(t)
			switch mode {
			case "expired":
				limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"iface":"wlan3","online":true,"last_seen":1,"ip":%q}}`, hnc08MAC, secondaryLimitIP))
			case "offline":
				limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"iface":"wlan3","online":false,"ip":%q}}`, hnc08MAC, secondaryLimitIP))
			case "duplicate":
				limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"iface":"wlan2","ip":%q},%q:{"iface":"wlan3","ip":%q}}`, hnc08MAC, hnc08IP, slotMAC2, hnc08IP))
			case "missing-port":
				hnc08Online(t, dir)
			case "lost-owner":
				if err := os.Remove(filepath.Join(dir, "run", "tc_root_owned_wlan3")); err != nil {
					t.Fatal(err)
				}
			case "new-link":
				k.idx["wlan3"]++
			case "upstream":
				inputs := v6CollectProbeInputsFn(dir)
				inputs[1].IsDefaultWAN = true
				v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput { return inputs }
			}
			r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "12mbit"})
			if !r.OK || r.Status != actionStatusPendingSync || syncPendingOnlineDeviceLimits(dir) != 0 || k.countUpserts(0)+k.countDeletes(0) != 0 {
				t.Fatalf("未核实归属仍触碰队列 %+v %v", r, k.upserts)
			}
			checkSchedule(t, dir, true, "")
		})
	}
}

func TestLimitSecondaryFirewall(t *testing.T) {
	k, dir, _ := secondaryLimitEnv(t)
	limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"iface":"wlan2","ip":%q},%q:{"iface":"wlan3","ip":%q}}`, slotMAC2, hnc08IP, hnc08MAC, secondaryLimitIP))
	if _, err := rulesStore.UpdateDeviceLimit(dir, slotMAC2, hnc08IP, "10", "2", true); err != nil {
		t.Fatal(err)
	}
	resolve, dump := v6ResolveIfaceIndexFn, nativeDumpIPv6NeighFn
	t.Cleanup(func() { v6ResolveIfaceIndexFn, nativeDumpIPv6NeighFn = resolve, dump })
	nativeCollectDevIPv6Fn = nil
	v6ResolveIfaceIndexFn = k.resolve
	nativeDumpIPv6NeighFn = func(allow map[int]bool) (map[string][]net.IP, error) {
		if len(allow) != 2 || !allow[hnc08Down] || !allow[15] {
			t.Fatalf("邻居查询范围 %v", allow)
		}
		return map[string][]net.IP{
			slotMAC2: {net.ParseIP("2001:db8:1::5"), net.ParseIP("2001:db8::99")},
			hnc08MAC: {net.ParseIP("2001:db8:2::5"), net.ParseIP("2001:db8::99")},
		}, nil
	}
	v4, v6, err := buildDeviceFirewallRestorePayloads(dir, "wlan3", hnc08MAC, secondaryLimitIP, 9, true, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(v6), "2001:db8::99") {
		t.Fatal("多个口共同声明的地址进入整链")
	}
	for _, addr := range []string{hnc08IP + "/32", secondaryLimitIP + "/32", "2001:db8:1::5/128", "2001:db8:2::5/128"} {
		if !strings.Contains(string(v4)+string(v6), "-d "+addr+" -j MARK") {
			t.Errorf("已限速设备的目标选择器被覆盖 %s", addr)
		}
	}
}

func TestLimitSecondaryMovesDuringWrite(t *testing.T) {
	for _, mode := range []string{"primary", "secondary", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := secondaryLimitEnv(t)
			k.upsertHook = func(n int, _ hnc08Call) error {
				if n == 1 {
					switch mode {
					case "primary":
						k.idx[hnc08Iface]++
					case "secondary":
						k.idx["wlan3"]++
					case "duplicate":
						limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"iface":"wlan2","ip":%q},%q:{"iface":"wlan3","ip":%q}}`, slotMAC2, secondaryLimitIP, hnc08MAC, secondaryLimitIP))
					}
				}
				return nil
			}
			r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "12mbit", "rate_up": "3mbit"})
			if r.OK || r.Status != actionStatusPartial || k.countUpserts(15) != 1 || k.countUpserts(0) != 1 || k.countDeletes(0) != 0 {
				t.Fatalf("失去归属后仍写入或补偿 %+v %v", r, k.upserts)
			}
			if down, up := hnc08Cfg(t, dir); down != "10" || up != "2" {
				t.Fatalf("失去归属后改写了原意图 %s/%s", down, up)
			}
			checkLimitScriptTicket(t, dir, true)
		})
	}
}

func TestLimitSecondaryIPv6Addresses(t *testing.T) {
	for _, mode := range []string{"unique", "duplicate", "same-mac", "unreadable"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := secondaryLimitEnv(t)
			limitTestDevices(t, dir, "{}")
			resolve, dump, candidates := v6ResolveIfaceIndexFn, nativeDumpIPv6NeighFn, limitV6CandidatesFn
			t.Cleanup(func() { v6ResolveIfaceIndexFn, nativeDumpIPv6NeighFn, limitV6CandidatesFn = resolve, dump, candidates })
			nativeCollectDevIPv6Fn = nil
			v6ResolveIfaceIndexFn = k.resolve
			const ip = "2001:db8:2::55"
			nativeDumpIPv6NeighFn = func(allow map[int]bool) (map[string][]net.IP, error) {
				out := map[string][]net.IP{}
				if allow[15] {
					out[hnc08MAC] = []net.IP{net.ParseIP(ip)}
				}
				if allow[hnc08Down] {
					switch mode {
					case "duplicate":
						out[slotMAC2] = []net.IP{net.ParseIP(ip)}
					case "same-mac":
						out[hnc08MAC] = []net.IP{net.ParseIP(ip)}
					case "unreadable":
						return nil, fmt.Errorf("主口邻居不可读")
					}
				}
				return out, nil
			}
			limitV6CandidatesFn = func(allow map[int]bool) (map[string]map[string]ipv6NeighCandidate, error) {
				raw, err := nativeDumpIPv6NeighFn(allow)
				out := make(map[string]map[string]ipv6NeighCandidate)
				for mac := range raw {
					out[mac] = map[string]ipv6NeighCandidate{ip: {}}
				}
				return out, err
			}
			ports := activeLimitPorts(dir, hnc08Iface)
			want := mode == "unique"
			if d := ports.neighbors()[hnc08MAC]; (d.iface == "wlan3" && d.key != "") != want {
				t.Errorf("自动重试口归属错误 %+v", d)
			}
			if d, err := ports.client(dir, hnc08MAC); err != nil || d.Online != want || want && d.Iface != "wlan3" {
				t.Errorf("手动限速口归属错误 %+v %v", d, err)
			}
			got, live, err := limitLiveV6(dir, "wlan3", hnc08MAC, 15, hnc08Up, 9)
			if live != want || want && (err != nil || len(got) != 1 || got[0] != ip) || !want && len(got) > 0 {
				t.Errorf("共享 IFB 地址归属错误 %v %v %v", got, live, err)
			}
			if mode == "duplicate" {
				limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"iface":"wlan3","online":true,"ip":%q}}`, hnc08MAC, secondaryLimitIP))
				r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "12mbit"})
				if r.OK || r.Error != "conflict" || k.countUpserts(0)+k.countDeletes(0) > 0 {
					t.Fatalf("双栈设备 IPv6 跨口冲突，仍允许调速 %+v %v", r, k.upserts)
				}
				if down, up := hnc08Cfg(t, dir); down != "10" || up != "2" {
					t.Fatalf("双栈冲突覆盖了原设置 %s/%s", down, up)
				}
			}
		})
	}
}

func TestLimitSecondaryAwaitIPv4(t *testing.T) {
	for _, mode := range []string{"unlisted", "missing-ip", "read-failed", "ipv6-only"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, minor := secondaryLimitEnv(t)
			old4, old6, resolve := neighDumpIfFn, nativeDumpIPv6NeighFn, v6ResolveIfaceIndexFn
			t.Cleanup(func() { neighDumpIfFn, nativeDumpIPv6NeighFn, v6ResolveIfaceIndexFn = old4, old6, resolve })
			nativeCollectDevIPv6Fn = nil
			v6ResolveIfaceIndexFn = k.resolve
			const ip6 = "2001:db8:3::6"
			nativeDumpIPv6NeighFn = func(allow map[int]bool) (map[string][]net.IP, error) {
				if !allow[15] {
					return nil, nil
				}
				return map[string][]net.IP{hnc08MAC: {net.ParseIP(ip6)}}, nil
			}
			neighDumpIfFn = func(idx int) ([]neigh.Entry, error) {
				if idx != 15 {
					return nil, nil
				}
				if mode == "read-failed" {
					return nil, fmt.Errorf("ARP unavailable")
				}
				state := uint16(neigh.NUDReachable)
				if mode == "ipv6-only" {
					state = neigh.NUDFailed
				}
				return []neigh.Entry{{IfIndex: 15, MAC: hnc08MAC, IP: net.ParseIP(secondaryLimitIP), State: state}}, nil
			}
			// 假内核只有一份下行地址表。将设备口的读写映射到该表。
			read, sync := limitRootFiltersFn, limitSyncV6Fn
			limitRootFiltersFn = func(idx int) ([]deviceRootFilter, error) {
				if idx == 15 {
					idx = hnc08Down
				}
				return read(idx)
			}
			limitSyncV6Fn = func(dir string, idx, mid int, ips []string, up bool, guard func() error) error {
				if !up && idx == 15 {
					idx = hnc08Down
				}
				return sync(dir, idx, mid, ips, up, guard)
			}
			limitTestDevices(t, dir, "{}")
			if mode == "missing-ip" {
				limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"iface":"wlan3","online":true}}`, hnc08MAC))
			}
			r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "4mbit", "rate_up": "4mbit"})
			if mode == "ipv6-only" {
				if !r.OK || r.Status != actionStatusApplied || len(k.uplinkV6[minor]) != 1 || k.uplinkV6[minor][0] != ip6 || k.uplinkV4[minor] != "" {
					t.Fatalf("真实 IPv6 单栈未下发 %+v", r)
				}
				return
			}
			if !r.OK || r.Status != actionStatusPendingSync || k.countUpserts(0) != 0 || syncPendingOnlineDeviceLimits(dir) != 0 {
				t.Fatalf("IPv4 尚未核实却返回双向生效 %+v，IFB v4=%q v6=%v", r, k.uplinkV4[minor], k.uplinkV6[minor])
			}
			limitTestDevices(t, dir, fmt.Sprintf(`{%q:{"iface":"wlan3","ip":%q}}`, hnc08MAC, secondaryLimitIP))
			if syncPendingOnlineDeviceLimits(dir) != 1 || k.uplinkV4[minor] != secondaryLimitIP || len(k.uplinkV6[minor]) != 1 || k.uplinkV6[minor][0] != ip6 {
				t.Fatalf("清单就绪后未补齐双栈 IFB v4=%q v6=%v", k.uplinkV4[minor], k.uplinkV6[minor])
			}
		})
	}
}
