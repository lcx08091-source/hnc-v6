//go:build linux || android

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func nativeRestoreTwoPorts(t *testing.T, s *server) {
	t.Helper()
	dir := s.hncDir
	mmWrite(t, dir, "run/hnc_state", "ACTIVE:wlan1\n")
	root := newHNC07Kernel()
	root.idx = map[string]int{"wlan1": 99, "wlan2": 100}
	for _, idx := range root.idx {
		root.put(idx, 1, DefaultHTBRootRateBps)
	}
	hnc07Install(t, root)
	hnc07HookArbiter(s.shaperArbiter(), root, nil)
	nlResolveIfaceIndexFn = root.resolve
	v6ResolveIfaceIndexFn = nlResolveIfaceIndexFn
	nlLimitRootOwnedFn = func(_, name string, idx int) bool {
		return idx > 0 && root.idx[name] == idx
	}
	v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput {
		return []V6IfaceProbeInput{
			{Name: "wlan1", Ifindex: 99, OperUp: true, IPv4CIDRs: []string{"192.168.43.1/24"}},
			{Name: "wlan2", Ifindex: 100, OperUp: true, IPv4CIDRs: []string{"192.168.44.1/24"}},
		}
	}
	v6ReconcileRestoreFn = func(*server) (V6MultiIfaceSnapshot, error) {
		return AnalyzeMultiInterfaces(v6CollectProbeInputsFn(dir), "wlan1", nil), nil
	}
}

// 在真实恢复入口驱动双栈防火墙读回，截获交给清理器的子类保留清单。
func TestNativeRestoreAppClients(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:11"
	const other = "aa:bb:cc:dd:ee:12"
	const ip = "192.168.44.21"
	const secondary = `{"ip":"192.168.44.21","online":true,"iface":"wlan2"}`
	for _, tc := range []struct {
		name, row               string
		dual, ndp, want4, want6 bool
	}{
		{"secondary", secondary, true, false, true, false},
		{"flat-secondary", "", true, false, true, false},
		{"expired-file", secondary, true, true, false, false},
		{"readback-wrong-port", secondary, true, false, true, false},
		{"dual-stack", secondary, true, true, true, true},
		{"legacy-neighbors", secondary, true, true, true, true},
		{"wrong-ndp-port", secondary, true, true, true, false},
		{"duplicate-ndp-port", secondary, true, true, true, false},
		{"no-row-dual-ndp", "", true, true, false, true},
		{"primary", `{"ip":"192.168.44.21","online":true,"iface":"wlan1"}`, true, false, true, false},
		{"unknown-port", `{"ip":"192.168.44.21","online":true}`, true, false, false, false},
		{"duplicate", secondary + `,"` + other + `":{"ip":"192.168.44.21","online":true,"iface":"wlan1"}`, true, false, false, false},
		{"unmanaged", `{"ip":"192.168.44.21","online":true,"iface":"wlan3"}`, true, true, false, false},
		{"expired-row", `{"ip":"192.168.44.21","online":true,"iface":"wlan2","last_seen":1}`, true, true, false, false},
		{"offline-stale-ndp", `{"online":false,"iface":"ap0"}`, false, true, false, false},
		{"simulated", `{"sim":true,"online":true,"iface":"ap0"}`, false, true, false, false},
		{"mismatched-mac", `{"online":true,"iface":"ap0","mac":"` + other + `"}`, false, true, false, false},
		{"online-ndp", `{"online":true,"iface":"ap0"}`, false, true, false, true},
		{"no-row-ndp", "", false, true, false, true},
		{"no-file-ndp", "", false, true, false, true},
		{"no-data", "", false, false, false, false},
		{"legacy-single", `{"ip":"192.168.44.21"}`, false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := nativeCapacityTestEnv(t)
			dir := s.hncDir
			w := installFWLab(t)
			if tc.dual {
				nativeRestoreTwoPorts(t, s)
			}
			mmWrite(t, dir, "data/rules.json", `{"blacklist":["`+mac+`"],"devices":{"`+mac+`":{"mark_id":2,"limit_enabled":true,"down_mbps":12}}}`)
			if tc.name == "flat-secondary" || tc.name == "expired-file" || tc.name == "offline-stale-ndp" {
				mmWrite(t, dir, "run/devices.flat", mac+" "+ip+" wlan2\n")
			}
			if tc.row != "" {
				mmWrite(t, dir, "data/devices.json", `{"`+mac+`":`+tc.row+`}`)
			} else if tc.name == "no-row-ndp" {
				mmWrite(t, dir, "data/devices.json", "{}")
			}
			if tc.name == "expired-file" {
				old := time.Now().Add(-2 * time.Minute)
				if err := os.Chtimes(filepath.Join(dir, "data/devices.json"), old, old); err != nil {
					t.Fatal(err)
				}
			}
			wrongPort := false
			if tc.name == "readback-wrong-port" {
				nativePipeRestoreExecFn = func(bin string, args []string, payload []byte, budget time.Duration) error {
					wrongPort = wrongPort || strings.Contains(string(payload), "-o wlan2 ")
					return w.apply(bin, args, []byte(strings.ReplaceAll(string(payload), "-o wlan2 ", "-o wlan1 ")), budget)
				}
			}
			mmWrite(t, dir, appLimitsFlatRelPath, mac+" alpha 3\n")
			mmWrite(t, dir, "run/ip_app_map.flat", "203.0.113.17 alpha "+mac+"\n2001:db8:9::17 alpha "+mac+"\n")
			if tc.name == "legacy-neighbors" {
				v6DumpIPv6NeighborsFn = func(map[int]bool) (map[string][]net.IP, error) {
					return map[string][]net.IP{mac: {net.ParseIP("fd00::21")}}, nil
				}
			} else if tc.ndp {
				old := v6RestoreCandidatesFn
				t.Cleanup(func() { v6RestoreCandidatesFn = old })
				v6DumpIPv6NeighborsFn = nil
				v6RestoreCandidatesFn = func(allowed map[int]bool) (map[string]map[string]ipv6NeighCandidate, error) {
					idx := 99
					if tc.dual && tc.name != "wrong-ndp-port" {
						idx = 100
					}
					stream := encodeTestNeighIPv6Msg(idx, nudStale, "fd00::21", mac, 9000)
					if tc.name == "duplicate-ndp-port" {
						stream = append(stream, encodeTestNeighIPv6Msg(99, nudReachable, "fd00::21", mac, 1)...)
					}
					stream = append(stream, testRTNLEncodeDone(1)...)
					candidates := make(map[string]map[string]ipv6NeighCandidate)
					if done, err := parseIPv6NeighDumpChunkCandidates(stream, allowed, candidates, nil); !done || err != nil {
						t.Fatal(done, err)
					}
					return candidates, nil
				}
			}
			stop := errors.New("停止在内核队列变更前")
			var child uint16
			v6CleanupOwnedHTBFn = func(_, _ string, _, _ int, _ bool, _ map[uint16]bool, children map[uint16]uint16) (int, error) {
				child = children[0x9001]
				return 0, stop
			}
			r, err := s.NativeFullRestoreV6()
			if tc.name == "expired-file" || tc.name == "readback-wrong-port" {
				if err == nil || errors.Is(err, stop) || r.FirewallUpdated || r.Complete || child != 0 {
					t.Fatalf("未拒绝失效的设备证据或错误的出口回执 %+v %v", r, err)
				}
				if tc.name == "readback-wrong-port" && !wrongPort {
					t.Fatal("未实际替换下行出口")
				}
				if tc.name == "expired-file" && len(w.calls) != 0 {
					t.Fatal("过期快照不应触发防火墙提交", w.calls)
				}
				return
			}
			if !errors.Is(err, stop) || !r.FirewallUpdated || tc.dual && strings.Join(r.DownstreamIfaces, ",") != "wlan1,wlan2" {
				t.Fatalf("未走到应用子树核对 %+v %v", r, err)
			}
			pending, parent := 1, uint16(0)
			if tc.want4 || tc.want6 {
				pending, parent = 0, 2
			}
			got4 := strings.Contains(w.tables["iptables mangle"], "-s 203.0.113.17/32 -d "+ip+"/32")
			got6 := strings.Contains(w.tables["ip6tables mangle"], "-s 2001:db8:9::17/128 -d fd00::21/128")
			if got4 != tc.want4 || got6 != tc.want6 || r.AppLimitPending != pending || child != parent {
				t.Errorf("应用 IPv4=%t IPv6=%t 待同步=%d 1:9001 父类=%x，期望 IPv4=%t IPv6=%t", got4, got6, r.AppLimitPending, child, tc.want4, tc.want6)
			}
			for _, f := range []struct {
				bin, target string
				want        bool
			}{
				{"iptables", "203.0.113.17", tc.want4}, {"ip6tables", "2001:db8:9::17", tc.want6},
			} {
				if strings.Contains(w.tables[f.bin+" filter"], f.target) != f.want {
					t.Errorf("%s 的 QUIC 规则与应用目标不一致", f.bin)
				}
				if tc.dual && f.want {
					name := "wlan2"
					if tc.name == "primary" {
						name = "wlan1"
					}
					if got := strings.Count(w.tables[f.bin+" mangle"], "-A HNC_APP_LIMIT_DOWN -o "+name+" "); got != 3 {
						t.Errorf("%s 下行重置、打标、保存共 %d 条限定到 %s", f.bin, got, name)
					}
				}
				if !strings.Contains(w.tables[f.bin+" filter"], "-A HNC_CTRL -m mac --mac-source "+mac+" -j DROP") {
					t.Errorf("%s 未保留设备封禁", f.bin)
				}
			}
			if tc.ndp && !strings.Contains(w.tables["ip6tables filter"], "-A HNC_CTRL -d fd00::21/128 -j DROP") {
				t.Error("独立的 IPv6 黑名单被删除")
			}
			if tc.name == "dual-stack" {
				mustOK(t, actionAppLimitClear(dir, map[string]string{"mac": mac}), "撤销应用限速")
				r, err = s.NativeFullRestoreV6()
				if !errors.Is(err, stop) || !r.FirewallUpdated || child != 0 || r.AppLimitPending != 0 {
					t.Fatalf("撤销后仍保留应用子类 %+v %v", r, err)
				}
				for key, rules := range w.tables {
					if strings.Contains(rules, "HNC_APP_LIMIT_") || strings.Contains(rules, "HNC_QUIC_APPLIM") {
						t.Errorf("%s 残留应用链 %s", key, rules)
					}
				}
			}
		})
	}
}

// 入口预检失败后改走兼容脚本。锁已交还时更换设备快照，检查实际传出的地址。
func TestNativeRestorePoliceRechecksClient(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:11"
	const ip = "192.168.43.21"
	const live = `{"ip":"192.168.43.21","online":true,"iface":"wlan1"}`
	for _, mode := range []string{"unchanged", "reassigned", "expired", "missing", "moved", "offline", "duplicate", "unknown-port"} {
		t.Run(mode, func(t *testing.T) {
			s, k, _ := nativeCapacityTestEnv(t)
			dir := s.hncDir
			nativeRestoreTwoPorts(t, s)
			k.put(100, 1, DefaultHTBRootRateBps)
			ipv6StackStateFn = func() string { return fwStackDisabled }
			nativeTCQdiscShowFn = func(string, string) string { return "" }
			mmWrite(t, dir, "data/rules.json", `{"devices":{"`+mac+`":{"mark_id":2,"limit_enabled":true,"up_mbps":8}}}`)
			mmWrite(t, dir, "data/devices.json", `{"`+mac+`":`+live+`}`)
			writeStub(t, dir, "tc_manager.sh", `echo "$*" >> "$HNC_DIR/run/calls.log"
exit 14
`)
			owned := nlLimitRootOwnedFn
			changed := false
			nlLimitRootOwnedFn = func(dir, iface string, idx int) bool {
				if _, err := os.Stat(filepath.Join(dir, "run/tc_action.lock")); !changed && os.IsNotExist(err) {
					changed = true
					path := filepath.Join(dir, "data/devices.json")
					switch mode {
					case "reassigned":
						mmWrite(t, dir, "data/devices.json", `{"aa:bb:cc:dd:ee:12":`+live+`}`)
					case "moved":
						mmWrite(t, dir, "data/devices.json", `{"`+mac+`":`+strings.ReplaceAll(live, "wlan1", "wlan2")+`}`)
					case "offline":
						mmWrite(t, dir, "data/devices.json", `{"`+mac+`":`+strings.ReplaceAll(live, "true", "false")+`}`)
					case "duplicate":
						mmWrite(t, dir, "data/devices.json", `{"`+mac+`":`+live+`,"aa:bb:cc:dd:ee:12":`+strings.ReplaceAll(live, "wlan1", "wlan2")+`}`)
					case "unknown-port":
						mmWrite(t, dir, "data/devices.json", `{"`+mac+`":{"ip":"`+ip+`","online":true}}`)
					case "expired":
						old := time.Now().Add(-2 * time.Minute)
						if err := os.Chtimes(path, old, old); err != nil {
							t.Fatal(err)
						}
					case "missing":
						if err := os.Remove(path); err != nil {
							t.Fatal(err)
						}
					}
				}
				return owned(dir, iface, idx)
			}
			r, err := s.NativeFullRestoreV6()
			if !changed || err == nil || r.Complete || r.DevicesRestored != 0 {
				t.Fatal("必须在解锁后复核并报告未完成", r, err)
			}
			b, err := os.ReadFile(filepath.Join(dir, "run/calls.log"))
			if mode == "unchanged" {
				if err != nil || string(b) != "set_uplink_police wlan1 2 "+ip+" 8000kbit "+mac+"\n" {
					t.Fatal(string(b), err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("地址未核实却交给脚本 %s", b)
			}
		})
	}
}
