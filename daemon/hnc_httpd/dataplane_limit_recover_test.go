//go:build linux || android

package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 仅替换 Linux/Android 边界和探测。真实执行恢复聚合、设备和根类读回、策略
// 收尾以及恢复标记，禁止向宿主接口写入 LAN fastlane 或防火墙。
func installLimitRestoreKernel(t *testing.T, s *server) *hnc08Kernel {
	t.Helper()
	k := newHNC08Kernel()
	k.put(99, 1, DefaultHTBRootRateBps)
	root := newHNC07Kernel()
	root.idx["ap0"] = 99
	delete(root.idx, "ifb0")
	root.put(99, 1, DefaultHTBRootRateBps)
	hnc07Install(t, root)
	hnc07HookArbiter(s.shaperArbiter(), root, nil)
	up, dump, clean, reconcile := v6UpsertDeviceHTBWithDirFn, v6DumpHTBClassStatsOnSockFn, v6CleanupOwnedHTBFn, v6ReconcileRestoreFn
	ip6, stack := ifaceHasIPv6AddrFn, ipv6StackStateFn
	t.Cleanup(func() { ifaceHasIPv6AddrFn, ipv6StackStateFn = ip6, stack })
	ifaceHasIPv6AddrFn = func(string) (bool, bool) { return true, true }
	ipv6StackStateFn = func() string { return fwStackEnabled }
	syncV6 := v6SyncOwnedDeviceFn
	t.Cleanup(func() { v6SyncOwnedDeviceFn = syncV6 })
	v6SyncOwnedDeviceFn = func(dir string, fd, idx, mid int, ips []net.IP, up bool) (int, error) {
		if dir != s.hncDir || idx != 99 || mid != 2 || up {
			return 0, errors.New("unexpected IPv6 sync owner")
		}
		return len(ips), nil
	}
	base, bins, neigh, resolve, owned := v6EnsureBaseHooksFn, v6ResolveRestoreBinFn, v6DumpIPv6NeighborsFn, v6ResolveIfaceIndexFn, nlLimitRootOwnedFn
	t.Cleanup(func() {
		v6UpsertDeviceHTBWithDirFn, v6DumpHTBClassStatsOnSockFn, v6CleanupOwnedHTBFn, v6ReconcileRestoreFn = up, dump, clean, reconcile
		v6EnsureBaseHooksFn, v6ResolveRestoreBinFn, v6DumpIPv6NeighborsFn, v6ResolveIfaceIndexFn, nlLimitRootOwnedFn = base, bins, neigh, resolve, owned
	})
	v6EnsureBaseHooksFn = func() bool { return false }
	v6ResolveRestoreBinFn = func(string) string { return "" }
	v6DumpIPv6NeighborsFn = func(map[int]bool) (map[string][]net.IP, error) { return nil, nil }
	v6ResolveIfaceIndexFn = nlResolveIfaceIndexFn
	nlLimitRootOwnedFn = func(_, name string, idx int) bool { return name == "ap0" && idx == 99 }
	v6UpsertDeviceHTBWithDirFn = k.upsert
	v6DumpHTBClassStatsOnSockFn = func(_ int, idx int) (map[string]HTBClassStat, error) {
		out, err := k.dump(idx)
		for id, stat := range out {
			stat.ParentRaw = rtnlHtbRootCls
			out[id] = stat
		}
		return out, err
	}
	v6CleanupOwnedHTBFn = func(_, _ string, _, _ int, _ bool, _ map[uint16]bool, _ map[uint16]uint16) (int, error) {
		return 0, nil
	}
	v6ReconcileRestoreFn = func(s *server) (V6MultiIfaceSnapshot, error) {
		return AnalyzeMultiInterfaces(v6CollectProbeInputsFn(s.hncDir), "ap0", nil), nil
	}
	return k
}

func TestLimitRestoreCountsOnlyVerifiedDevices(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:11"
	for _, scenario := range []string{"offline-preset", "upsert-failure", "no-op", "bad-rate", "missing-dump", "cleanup-failure", "no-downstream", "police-failure", "preflight-noop", "post-write-never-fallback", "neighbor-incomplete", "ipv6-disabled", "stale-cleanup-failure", "neighbor-changed", "ok"} {
		t.Run(scenario, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "ap0")
			origProbe := v6CollectProbeInputsFn
			t.Cleanup(func() { v6CollectProbeInputsFn = origProbe })
			v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput {
				return []V6IfaceProbeInput{{Name: "ap0", Ifindex: 99, OperUp: true, IPv4CIDRs: []string{"192.168.43.1/24"}}}
			}
			writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"aa:bb:cc:dd:ee:11":{"mark_id":2,"ip":"192.168.43.21","limit_enabled":true,"down_mbps":20,"up_mbps":8}}}`)
			writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"aa:bb:cc:dd:ee:11":{"ip":"192.168.43.21","online":true}}`)
			writeFileT(t, filepath.Join(dir, "bin", "tc_manager.sh"), "#!/bin/sh\necho run > \"$HNC_DIR/run/called\"\nexit 0\n")
			police := newMockPoliceKernel(t)
			s := &server{hncDir: dir}
			k := installLimitRestoreKernel(t, s)
			switch scenario {
			case "offline-preset":
				if err := rulesStore.SetDeviceField(dir, mac, "limit_pending_sync", true); err != nil {
					t.Fatal(err)
				}
			case "upsert-failure":
				k.upsertErr[99] = errors.New("denied")
			case "no-op":
				v6UpsertDeviceHTBWithDirFn = func(string, int, uint16, uint64, uint64, uint32, uint32, uint32, uint32, uint32, string, bool) error {
					return nil
				}
			case "ipv6-disabled":
				ipv6StackStateFn = func() string { return fwStackDisabled }
				v6DumpIPv6NeighborsFn = func(map[int]bool) (map[string][]net.IP, error) {
					t.Fatal("IPv6 dump with stack disabled")
					return nil, nil
				}
				v6SyncOwnedDeviceFn = func(_ string, _, _, _ int, _ []net.IP, _ bool) (int, error) {
					t.Fatal("filters touched with stack disabled")
					return 0, nil
				}
			case "neighbor-incomplete":
				v6DumpIPv6NeighborsFn = func(map[int]bool) (map[string][]net.IP, error) { return nil, errors.New("interrupted dump") }
			case "stale-cleanup-failure":
				v6SyncOwnedDeviceFn = func(_ string, _, _, _ int, _ []net.IP, _ bool) (int, error) {
					return 0, errors.New("cannot remove obsolete filter")
				}
			case "neighbor-changed":
				before := v6SyncOwnedDeviceFn
				v6SyncOwnedDeviceFn = func(dir string, fd, idx, mid int, ips []net.IP, up bool) (int, error) {
					v6ResolveIfaceIndexFn = func(string) (int, error) { return 100, nil }
					return before(dir, fd, idx, mid, ips, up)
				}
			case "bad-rate":
				v6UpsertDeviceHTBWithDirFn = func(string, int, uint16, uint64, uint64, uint32, uint32, uint32, uint32, uint32, string, bool) error {
					k.put(99, 2, 125000)
					return nil
				}
			case "missing-dump":
				k.dumpErr[99] = errors.New("truncated")
			case "cleanup-failure":
				v6CleanupOwnedHTBFn = func(_, _ string, _, _ int, _ bool, _ map[uint16]bool, _ map[uint16]uint16) (int, error) {
					return 0, errors.New("foreign")
				}
			case "no-downstream":
				v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput { return nil }
			case "preflight-noop":
				nativeTCQdiscShowFn = func(string, string) string { return "" }
			case "police-failure", "post-write-never-fallback":
				police.result = func(cmd string) (bool, error) {
					if strings.Contains(cmd, "filter add") {
						return true, errors.New("cannot add after cleanup")
					}
					return false, nil
				}
			}
			rep, err := s.NativeFullRestoreV6()
			if scenario == "neighbor-incomplete" && len(k.upserts) != 0 {
				t.Fatal("overwrote state after incomplete dump")
			}
			_, script := os.Stat(filepath.Join(dir, "run", "called"))
			data, readErr := os.ReadFile(filepath.Join(dir, "run", "v6_native_restore.json"))
			var snapshot V6NativeRestoreReport
			if readErr != nil || json.Unmarshal(data, &snapshot) != nil || rep.Complete != (err == nil) || snapshot.Complete != rep.Complete || len(snapshot.Warnings) != len(rep.Warnings) || snapshot.RestoredAtMs != rep.RestoredAtMs {
				t.Fatalf("wrong restore report %s %v %+v", data, readErr, rep)
			}
			if scenario == "ipv6-disabled" && snapshot.IPv6Skipped == "" {
				t.Fatal("missing IPv6 skip reason")
			}
			if scenario == "ok" || scenario == "ipv6-disabled" {
				if err != nil || rep.DevicesRestored != 1 {
					t.Fatalf("%+v %v", rep, err)
				}
				return
			}
			if rep.DevicesRestored != 0 {
				t.Fatalf("false success %+v err=%v", rep, err)
			}
			if scenario == "offline-preset" {
				dm, _, readErr := rulesStore.GetDeviceMap(dir, mac)
				if readErr != nil || !anyToRuleBool(dm["limit_pending_sync"]) || len(k.upserts) > 0 {
					t.Fatalf("pending preset consumed: %+v %v", dm, readErr)
				}
				return
			}
			if (script == nil) != (scenario == "preflight-noop") {
				t.Fatalf("unsafe or missing fallback, calls=%v %+v %v", police.calls, rep, err)
			}
			if err == nil || len(rep.Warnings) == 0 {
				t.Fatalf("missing failure %+v", rep)
			}
			if _, e := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); e != nil {
				t.Fatalf("missing repair marker %+v %v", rep, e)
			}
		})
	}
}

func TestLimitRestoreCleanupRefusesUnknownTargets(t *testing.T) {
	classes := map[string]HTBClassStat{
		"1:1":    {HandleRaw: rtnlHtbRootCls, ParentRaw: rtnlHtbRootMaj},
		"1:5":    {HandleRaw: 0x10005, ParentRaw: rtnlHtbRootCls},
		"1:9001": {HandleRaw: 0x19001, ParentRaw: 0x10005},
	}
	known := func() staleHTBEvidence {
		return staleHTBEvidence{filters: map[uint32][]tcIngressFilter{
			0x10000: {{kind: "fw", handle: 0x850000, markMask: 0xff0000, priority: 1, protocol: 3, classID: 0x10005}},
			0x10005: {{kind: "fw", handle: 0x04000000, markMask: 0xfc000000, priority: 1, protocol: 3, classID: 0x19001}},
		}}
	}
	for _, mode := range []string{"unknown-root", "wrong-mask", "wrong-target", "unknown-leaf", "missing", "ok"} {
		t.Run(mode, func(t *testing.T) {
			ev := known()
			switch mode {
			case "unknown-root":
				delete(ev.filters, 0x10000)
			case "wrong-mask":
				ev.filters[0x10005][0].markMask |= 1
			case "wrong-target":
				ev.filters[0x10005][0].classID = 0x19002
			case "unknown-leaf":
				ev.leaves = map[uint32]rtnlQdiscBrief{0x19001: {handle: 0x13370000, kind: "netem"}}
			case "missing":
				ev = staleHTBEvidence{}
			}
			batch, err := buildStaleHTBTeardownBatch(t.TempDir(), 7, false, classes, nil, nil, ev)
			if mode != "ok" {
				if err == nil || len(batch) != 0 {
					t.Fatalf("unknown target modified %v %v", len(batch), err)
				}
				return
			}
			if err != nil || len(batch) != 4 {
				t.Fatalf("%v %v", len(batch), err)
			}
			for _, msg := range batch {
				if binary.LittleEndian.Uint16(msg[4:]) == rtnlDelTFilter && binary.LittleEndian.Uint32(msg[24:]) == 0 {
					t.Fatal("wildcard filter deletion")
				}
			}
		})
	}
}
