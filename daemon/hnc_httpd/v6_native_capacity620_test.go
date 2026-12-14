//go:build linux || android

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nativeCapacityTestEnv(t *testing.T) (*server, *hnc08Kernel, *mockPoliceKernel) {
	t.Helper()
	t.Setenv("HNC_V6_MAX_ADDRS", "")
	dir := setupNativeTierTestEnv(t, "ap0")
	probe := v6CollectProbeInputsFn
	t.Cleanup(func() { v6CollectProbeInputsFn = probe })
	v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput {
		return []V6IfaceProbeInput{{Name: "ap0", Ifindex: 99, OperUp: true, IPv4CIDRs: []string{"192.168.43.1/24"}}}
	}
	police := newMockPoliceKernel(t)
	s := &server{hncDir: dir}
	return s, installLimitRestoreKernel(t, s), police
}

// 真实 HTTP → 原生恢复与落盘；设备类、邻居、过滤器及防火墙均用隔离替身。
func TestNativeIPv6Capacity620(t *testing.T) {
	const a, b, other = "aa:bb:cc:dd:ee:11", "aa:bb:cc:dd:ee:12", "aa:bb:cc:dd:ee:13"
	addresses := func(n int) []net.IP {
		ips := make([]net.IP, n)
		for i := range ips {
			ips[i] = net.ParseIP(fmt.Sprintf("2001:db8::%x", i+1))
		}
		return ips
	}
	for _, tc := range []struct {
		name                                         string
		count, selected, conflicts, excess, restored int
	}{
		{"at-limit", 16, 16, 0, 0, 2},
		{"overflow", 17, 16, 0, 1, 1},
		{"conflict", 2, 1, 1, 0, 1},
		{"all-conflict", 1, 0, 1, 0, 1},
		{"both-owners", 2, 1, 1, 0, 0},
		{"conflict-before-cap", 18, 16, 1, 1, 1},
		{"raw-ranking", 18, 16, 1, 1, 1},
		{"small-cap", 4, 3, 0, 1, 1},
		{"small-and-native-cap", 18, 3, 0, 15, 1},
		{"large-cap", 17, 16, 0, 1, 1},
		{"invalid-cap", 2, 0, 0, 0, 0},
		{"unmanaged", 1, 1, 0, 0, 2},
		{"duplicate", 16, 16, 0, 0, 2},
		{"hard-failure", 17, 16, 0, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, k, _ := nativeCapacityTestEnv(t)
			dir := s.hncDir
			writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"aa:bb:cc:dd:ee:11":{"mark_id":2,"limit_enabled":true,"down_mbps":20},"aa:bb:cc:dd:ee:12":{"mark_id":3,"limit_enabled":true,"down_mbps":10},"aa:bb:cc:dd:ee:13":{"mark_id":4,"limit_enabled":false,"down_mbps":2}}}`)
			writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"aa:bb:cc:dd:ee:11":{"ip":"192.168.43.21","online":true},"aa:bb:cc:dd:ee:12":{"ip":"192.168.43.22","online":true}}`)
			rows := map[string][]net.IP{a: addresses(tc.count), b: {net.ParseIP("fd00::aa")}}
			var fw *fwLab
			switch tc.name {
			case "small-cap":
				if err := rulesStore.SetBlacklist(dir, other, true); err != nil {
					t.Fatal(err)
				}
				rows[other] = []net.IP{net.ParseIP("fd00::74"), net.ParseIP("fd00::75"), net.ParseIP("fd00::76"), net.ParseIP("fd00::77")}
				fw = installFWLab(t)
				t.Setenv("HNC_V6_MAX_ADDRS", "3")
			case "small-and-native-cap":
				t.Setenv("HNC_V6_MAX_ADDRS", "3")
			case "large-cap":
				t.Setenv("HNC_V6_MAX_ADDRS", "256")
			case "invalid-cap":
				t.Setenv("HNC_V6_MAX_ADDRS", "257")
			case "conflict", "all-conflict", "conflict-before-cap":
				rows[other] = []net.IP{rows[a][0]}
			case "both-owners":
				rows[b] = append(rows[b], rows[a][0])
			case "duplicate":
				rows[a] = append(rows[a], rows[a][0], net.ParseIP("fe80::1"))
			case "unmanaged":
				rows[other] = addresses(20)[1:]
			}
			dumps := 0
			v6DumpIPv6NeighborsFn = func(allow map[int]bool) (map[string][]net.IP, error) {
				dumps++
				if len(allow) != 1 || !allow[99] {
					t.Fatalf("unexpected interfaces %v", allow)
				}
				return rows, nil
			}
			if tc.name == "raw-ranking" {
				old := v6RestoreCandidatesFn
				t.Cleanup(func() { v6RestoreCandidatesFn = old })
				v6DumpIPv6NeighborsFn = nil
				v6RestoreCandidatesFn = func(allow map[int]bool) (map[string]map[string]ipv6NeighCandidate, error) {
					dumps++
					var stream []byte
					for i, ip := range rows[a] {
						stream = append(stream, encodeTestNeighIPv6Msg(99, nudStale, ip.String(), a, uint32(i+10))...)
					}
					// 最后一条低优先级地址后来得到确认，另一个 MAC 也声明了第一条。
					stream = append(stream, encodeTestNeighIPv6Msg(99, nudReachable, rows[a][17].String(), a, 1)...)
					stream = append(stream, encodeTestNeighIPv6Msg(99, nudReachable, rows[a][0].String(), other, 2)...)
					stream = append(stream, encodeTestNeighIPv6Msg(99, nudReachable, rows[b][0].String(), b, 3)...)
					stream = append(stream, testRTNLEncodeDone(1)...)
					candidates := make(map[string]map[string]ipv6NeighCandidate)
					order := 0
					if done, err := parseIPv6NeighDumpChunkCandidates(stream, allow, candidates, &order); err != nil || !done {
						t.Fatalf("raw neighbor dump: done=%v err=%v", done, err)
					}
					return candidates, nil
				}
			}
			applied := map[int][]net.IP{}
			v6SyncOwnedDeviceFn = func(_ string, _, idx, mid int, ips []net.IP, up bool) (int, error) {
				if idx != 99 || up || (mid != 2 && mid != 3) {
					t.Fatalf("unexpected target %d/%d/%v", idx, mid, up)
				}
				if tc.name == "hard-failure" {
					return 0, errors.New("readback failed")
				}
				applied[mid] = ips
				return len(ips), nil
			}
			w := httptest.NewRecorder()
			s.apiV6NativeSubtreesPost(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"action":"full_restore"}`)))
			var response struct {
				OK     bool                  `json:"ok"`
				Status string                `json:"status"`
				Detail string                `json:"detail"`
				Error  string                `json:"error"`
				Report V6NativeRestoreReport `json:"report"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(dir, "run", "v6_native_restore.json"))
			if err != nil {
				t.Fatal(err)
			}
			var saved struct {
				Complete bool `json:"complete"`
				Partial  map[string]struct {
					Mid       int `json:"mark_id"`
					Selected  int `json:"selected"`
					Conflicts int `json:"conflicts"`
					Excess    int `json:"over_capacity"`
				} `json:"ipv6_partial"`
			}
			if err := json.Unmarshal(data, &saved); err != nil {
				t.Fatal(err)
			}
			_, pending := os.Stat(filepath.Join(dir, "run", "tc_restore_pending"))
			if tc.name == "invalid-cap" {
				if w.Code != 500 || response.OK || response.Status == "partial" || !strings.Contains(response.Error, "IPv6 地址上限无效") ||
					saved.Complete || len(k.upserts) != 0 || response.Report.FirewallUpdated || dumps != 0 {
					t.Fatalf("invalid configuration ignored: %s", w.Body)
				}
				return
			}
			if tc.name == "hard-failure" {
				if w.Code != 500 || response.OK || response.Status == "partial" || !strings.Contains(response.Error, "readback failed") || pending != nil || saved.Complete {
					t.Fatalf("hard failure hidden: %s pending=%v", w.Body, pending)
				}
				return
			}
			partial := tc.restored != 2
			if dumps != 1 || !os.IsNotExist(pending) || saved.Complete == partial || response.Report.Complete == partial ||
				response.OK == partial || response.Report.DevicesRestored != tc.restored || len(saved.Partial) != 2-tc.restored {
				t.Fatalf("incorrect coverage: %s, pending=%v dumps=%d", w.Body, pending, dumps)
			}
			if partial {
				d := saved.Partial[a]
				if w.Code != 500 || response.Status != "partial" || response.Detail == "" || d.Mid != 2 || d.Selected != tc.selected || d.Conflicts != tc.conflicts || d.Excess != tc.excess ||
					!strings.Contains(strings.Join(response.Report.Warnings, " "), a) {
					t.Fatalf("missing partial reason: %s", w.Body)
				}
			} else if w.Code != 200 {
				t.Fatalf("unexpected response: %s", w.Body)
			}
			if len(applied[2]) != tc.selected || len(applied[3]) != 1 || !applied[3][0].Equal(net.ParseIP("fd00::aa")) {
				t.Fatalf("unrelated policy lost, filters=%v", applied)
			}
			for _, ip := range applied[2] {
				if tc.conflicts != 0 && ip.Equal(rows[a][0]) {
					t.Fatalf("conflicting address selected: %v", applied)
				}
			}
			if tc.name == "raw-ranking" && !applied[2][0].Equal(rows[a][17]) {
				t.Fatal("highest priority address dropped before selection")
			}
			if fw != nil && (!strings.Contains(fw.tables["ip6tables filter"], "-A HNC_CTRL -d fd00::77/128 -j DROP") ||
				!strings.Contains(fw.tables["ip6tables mangle"], "-A HNC_MARK -d 2001:db8::4/128 ")) {
				t.Fatalf("TC capacity reduced firewall coverage: %+v", fw.tables)
			}
			if tc.name == "overflow" {
				card := s.evalShapingOffloadCard(dir, true)
				if card.ReasonCode != "tc_ipv6_capacity" || card.Metrics["ipv6_capacity"] != true || card.Metrics["restore_pending"] != false || card.FixAction != "" {
					t.Fatalf("missing capacity warning or false retry: %+v", card)
				}
				rows[a] = rows[a][:16]
				rep, err := s.NativeFullRestoreV6()
				card = s.evalShapingOffloadCard(dir, true)
				if err != nil || !rep.Complete || rep.DevicesRestored != 2 || card.Metrics["ipv6_capacity"] != false || card.Metrics["restore_pending"] != false {
					t.Fatalf("capacity did not recover: %+v err=%v card=%+v", rep, err, card)
				}
			}
			if tc.excess == 0 {
				if _, capacity, ok := shapingRestorePartial(dir); capacity || !ok {
					t.Fatal("non-capacity condition incorrectly reported as overflow")
				}
			}
		})
	}
}

// 真实执行原生恢复、队列重放、TC 锁与回执判断。脚本只在临时目录检查
// 父锁和已落盘的同代快照，绝不调用系统 tc 或处理任何网络配置。
func TestNativeIPv6Capacity620Leaf(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:11"
	for _, mode := range []string{"delay", "sqm", "strict", "conflict", "ipv6-only", "readback-failed", "failed-sync", "lost-parent", "replaced-ap", "replaced-ifb", "bad-receipt"} {
		t.Run(mode, func(t *testing.T) {
			s, k, police := nativeCapacityTestEnv(t)
			dir := s.hncDir
			t.Setenv("HNC_V6_MAX_ADDRS", "1")
			fields := `"delay_enabled":true,"jitter_ms":5`
			action := "set_delay"
			if mode == "sqm" {
				fields, action = `"sqm_enabled":true`, "set_sqm"
			}
			writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"`+mac+`":{"mark_id":2,`+fields+`}}}`)
			online := `{"` + mac + `":{"ip":"192.168.43.21","online":true,"iface":"ap0"}}`
			if mode == "ipv6-only" {
				online = "{}"
			}
			writeFileT(t, filepath.Join(dir, "data", "devices.json"), online)
			oldUp := nlLimitLinkUpFn
			t.Cleanup(func() { nlLimitLinkUpFn = oldUp })
			nlLimitLinkUpFn = func(i int) bool { return i == 100 }
			nlLimitRootOwnedFn = func(_, name string, idx int) bool {
				return name == "ap0" && idx == 99 || name == "ifb0" && idx == 100
			}
			prevResolve := nlResolveIfaceIndexFn
			nlResolveIfaceIndexFn = func(name string) (int, error) {
				if mode == "replaced-ap" && name == "ap0" || mode == "replaced-ifb" && name == "ifb0" {
					if _, err := os.Stat(filepath.Join(dir, "run", "calls.log")); err == nil {
						return 101, nil
					}
				}
				if name == "ifb0" {
					return 100, nil
				}
				return prevResolve(name)
			}
			v6ResolveIfaceIndexFn = nlResolveIfaceIndexFn
			k.put(100, 1, DefaultHTBRootRateBps)
			police.filters = []tcIngressFilter{{protocol: rtnlEthPAll, kind: "matchall", priority: 2, redirect: 100}}
			v6DumpIPv6NeighborsFn = func(map[int]bool) (map[string][]net.IP, error) {
				ips := []net.IP{net.ParseIP("2001:db8::1")}
				if mode == "conflict" {
					return map[string][]net.IP{mac: ips, "aa:bb:cc:dd:ee:99": ips}, nil
				}
				if mode != "strict" {
					ips = append(ips, net.ParseIP("2001:db8::2"))
				}
				return map[string][]net.IP{mac: ips}, nil
			}
			v6SyncOwnedDeviceFn = func(_ string, _, idx, mid int, ips []net.IP, up bool) (int, error) {
				if (!up && idx != 99) || (up && idx != 100) || mid != 2 {
					t.Fatalf("unexpected filter owner: %d/%d/%t", idx, mid, up)
				}
				if up && mode == "failed-sync" {
					return 0, errors.New("IFB selectors lost")
				}
				return len(ips), nil
			}
			hook := ""
			if mode == "readback-failed" {
				hook = "exit 14"
			} else if mode == "lost-parent" {
				hook = `echo "0 other 0" > "$owner"`
			} else if mode == "bad-receipt" {
				hook = "exit 0"
			}
			writeStub(t, dir, "tc_manager.sh", `
owner="$HNC_DIR/run/tc_action.lock/owner"
read -r pid op epoch < "$owner" || exit 14
[ "$HNC_TC_LOCK_HELD" = "$pid" ] && [ -n "$epoch" ] || exit 14
read -r header < "$HNC_DIR/run/v6/$HNC_CLIENT_MAC" || exit 14
[ "$header" = "#hnc_v6 iface=ap0 mark=2 ing=1 ifindex=99 ifbindex=100" ] || exit 14
echo "$1 $op ${HNC_V6_MAX_ADDRS:-strict}" >> "$HNC_DIR/run/calls.log"
`+hook+`
case "$1" in
set_delay) echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified ;;
set_sqm) echo SQM_APPLY_MODE=on; echo SQM_QDISC=cake; echo SQM_QDISC_UP=cake ;;
*) exit 14 ;;
esac
`)
			rep, err := s.NativeFullRestoreV6()
			_, pending := os.Stat(filepath.Join(dir, "run", "tc_restore_pending"))
			log := strings.TrimSpace(aqCalls(t, dir))
			want := action + " restore_v6_leaf 1"
			if mode == "strict" {
				want = action + " " + action + " strict"
			} else if mode == "failed-sync" {
				want = ""
			}
			if log != want {
				t.Fatalf("unexpected invocation: %q want %q (%+v, err=%v)", log, want, rep, err)
			}
			switch mode {
			case "strict":
				if err != nil || !rep.Complete || rep.DevicesRestored != 1 || !os.IsNotExist(pending) {
					t.Fatalf("ordinary replay: %+v err=%v pending=%v", rep, err, pending)
				}
			case "failed-sync", "readback-failed", "lost-parent", "replaced-ap", "replaced-ifb", "bad-receipt":
				if err == nil || errors.Is(err, errNativeIPv6Partial) || rep.Complete || pending != nil {
					t.Fatalf("hard failure hidden: %+v err=%v pending=%v", rep, err, pending)
				}
			case "conflict":
				if err != errNativeIPv6Partial || rep.Complete || rep.IPv6Partial[mac].Conflicts != 1 || !os.IsNotExist(pending) {
					t.Fatalf("conflict-only replay: %+v err=%v pending=%v", rep, err, pending)
				}
			default:
				if err != errNativeIPv6Partial || rep.Complete || rep.IPv6Partial[mac].OverCapacity != 1 || !os.IsNotExist(pending) {
					t.Fatalf("partial replay: %+v err=%v pending=%v", rep, err, pending)
				}
			}
		})
	}
}

// 由同一热点从双栈切换到纯 IPv4。只有确认不再需要 IPv6 且设备恢复
// 成功时，才允许移除本接口的容量行。未知和失败不能冒充恢复。
func TestNativeIPv6Capacity620Expiry(t *testing.T) {
	const own = "ap0 0 ipv6_capacity\n"
	const other = "ap1 0 ipv6_capacity\n"
	for _, scenario := range []string{"stack-disabled", "v4-only", "address-unknown", "restore-failed"} {
		t.Run(scenario, func(t *testing.T) {
			s, k, _ := nativeCapacityTestEnv(t)
			dir := s.hncDir
			writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"aa:bb:cc:dd:ee:11":{"mark_id":2,"limit_enabled":true,"down_mbps":20}}}`)
			writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"aa:bb:cc:dd:ee:11":{"ip":"192.168.43.21","online":true}}`)
			path := filepath.Join(dir, "run", "tc_restore_partial")
			writeFileT(t, path, own+other)
			if card := s.evalShapingOffloadCard(dir, true); card.ReasonCode != "tc_ipv6_capacity" {
				t.Fatalf("missing initial warning: %+v", card)
			}
			ipv6 := scenario == "address-unknown"
			if scenario == "stack-disabled" {
				ipv6StackStateFn = func() string { return fwStackDisabled }
			} else {
				ifaceHasIPv6AddrFn = func(string) (bool, bool) { return false, !ipv6 }
			}
			if scenario == "restore-failed" {
				k.upsertErr[99] = errors.New("no device class")
			}
			dumps := 0
			v6DumpIPv6NeighborsFn = func(map[int]bool) (map[string][]net.IP, error) {
				dumps++
				return nil, errors.New("IPv6 dump unavailable")
			}
			report, err := s.NativeFullRestoreV6()
			keep := ipv6 || scenario == "restore-failed"
			if (err != nil) != keep || report.Complete == keep || (dumps > 0) != ipv6 {
				t.Fatalf("unexpected restore: %+v err=%v dumps=%d", report, err, dumps)
			}
			want := other
			if keep {
				want = own + other
			} else if report.IPv6Skipped == "" || report.DevicesRestored != 1 {
				t.Fatalf("unconfirmed IPv4-only restore: %+v", report)
			}
			if data, readErr := os.ReadFile(path); readErr != nil || string(data) != want {
				t.Errorf("capacity rows got %q want %q err=%v", data, want, readErr)
			}
			if card := s.evalShapingOffloadCard(dir, true); card.Metrics["ipv6_capacity"] != keep {
				t.Errorf("capacity state out of sync with restore: %+v", card)
			}
		})
	}
}
