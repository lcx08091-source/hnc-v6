package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpress620PreflightBeforeMutation(t *testing.T) {
	for _, mode := range []string{"foreign", "silent", "hotplug", "tc-foreign", "tc-silent", "foreign-split", "tc-foreign-split"} {
		t.Run(mode, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			actor := NewDataplaneActor()
			defer actor.Close()
			old := inspectV6SpecialClass
			t.Cleanup(func() { inspectV6SpecialClass = old })
			writes, reads, idx := 0, 0, 11
			inspectV6SpecialClass = func(dir, iface string, ifindex, fd int, spec v6SpecialClassSpec) (v6SpecialState, error) {
				reads++
				if strings.HasSuffix(mode, "foreign") {
					return v6SpecialState{}, errors.New("foreign priority filter")
				}
				if mode == "hotplug" {
					idx = 99
				}
				s := v6SpecialState{}
				s.root.RateBps, s.root.CeilBps = DefaultHTBRootRateBps, DefaultHTBRootRateBps
				s.def.RateBps, s.def.CeilBps = DefaultHTBRootRateBps, DefaultHTBRootRateBps
				if strings.HasSuffix(mode, "-split") {
					s.def.RateBps = kbpsToBytesPerSec(5000)
				}
				return s, nil
			}
			withMockDPTierHooks(t, func(h *dpTierHooks) {
				h.openSocket = func() (int, error) {
					if strings.HasPrefix(mode, "tc-") {
						return -1, errors.New("no netlink")
					}
					return 100, nil
				}
				h.closeSocket = func(int) {}
				h.ifaceIndex = func(name string) (int, error) {
					if name == "wlan2" {
						return idx, nil
					}
					if name == "ifb0" {
						return 12, nil
					}
					return 0, errors.New("no interface")
				}
				h.applyBatchOnSock = func(int, [][]byte) (int, error) { writes++; return 1, nil }
				h.clsactPinnedReady = func(string, string) bool { return true }
				h.resolveBin = func(name string) string { return name }
				h.runTier3Cmd = func(string, []string, []byte) error { writes++; return nil }
			})
			err := applyVectorExpressOnActor(actor, dir, true, v6ExpressDefaultMark, 85000)
			if err == nil || actor.Status().ExpressActive {
				t.Errorf("accepted unverified writes=%d reads=%d err=%v", writes, reads, err)
			}
			if (mode == "hotplug" || strings.Contains(mode, "foreign")) && writes != 0 {
				t.Errorf("foreign or changed interface modified: %d", writes)
			}
			if strings.Contains(mode, "silent") && (writes != 1 || reads < 2) {
				t.Errorf("silent command result must be verified; reads=%d writes=%d", reads, writes)
			}
		})
	}
}
func TestExpress620GenerationInvalidatesClassStatus(t *testing.T) {
	for _, scope := range []string{"wlan2", "*"} {
		a := NewDataplaneActor()
		if err := a.Do("seed", func(a *DataplaneActor) error {
			a.shaperSpec.iface = "wlan2"
			a.leashSpec.active = true
			a.leashSpec.rateKbps = 720
			a.expressSpec.active = true
			a.reconcileMap = map[string]string{"express:/data/local/hnc:wlan2": "X", "leash:/data/local/hnc:wlan2": "X"}
			a.invalidateReconcileLocked("", scope)
			a.publishSnapshotLocked()
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		snap := a.Status()
		a.Close()
		if snap.ExpressActive || snap.UpdateLeashKbps != 0 {
			t.Errorf("%s preserved obsolete applied status %+v", scope, snap)
		}
	}
}

type expressReadback struct {
	rootDown, rootUp, defaultDown, defaultUp int
	slot                                     string
}

// 表中每个对象代表一次按接口读取到的真实树形状。写入被单独截取和解析。
// 这些测试不使用主机的网卡、进程或 netlink socket。
func installExpressReadbacks(t *testing.T, dir string, states ...expressReadback) {
	t.Helper()
	path := filepath.Join(dir, "data", "rules.json")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := os.WriteFile(path, []byte(`{"version":1,"devices":{}}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	orig, oldReady := inspectV6SpecialClass, expressEarlyMarkReady
	seen := map[string]int{}
	t.Cleanup(func() { inspectV6SpecialClass = orig; expressEarlyMarkReady = oldReady })
	expressEarlyMarkReady = func(dpTierHooks, string, string, int, int) bool { return true }
	inspectV6SpecialClass = func(dir, iface string, idx, fd int, spec v6SpecialClassSpec) (v6SpecialState, error) {
		if spec.classID != 0x18010 {
			return orig(dir, iface, idx, fd, spec)
		}
		i := seen[iface]
		if spec.unfinishedClass != nil {
			i--
		} else {
			seen[iface]++
		}
		if i < 0 || i >= len(states) {
			return v6SpecialState{}, errors.New("意外的额外读回")
		}
		state := states[i]
		root, def := state.rootDown, state.defaultDown
		if iface == "ifb0" {
			root, def = state.rootUp, state.defaultUp
		}
		v := v6SpecialState{}
		v.root.RateBps, v.root.CeilBps = uint64(root)*125, uint64(root)*125
		v.def.RateBps, v.def.CeilBps = uint64(def)*125, uint64(def)*125
		switch state.slot {
		case "legacy", "legacy-active":
			v.legacy.class = HTBClassStat{HandleRaw: 0x10010, ParentRaw: rtnlHtbRootCls, RateBps: 1250000, CeilBps: uint64(root) * 125}
			if state.slot == "legacy-active" {
				v.target.class = HTBClassStat{HandleRaw: 0x18010, ParentRaw: rtnlHtbRootCls, RateBps: 1250000, CeilBps: uint64(root) * 125}
				v.target.oldIPv6, v.target.ipv6 = true, true
			}
			v.legacy.leafHandle, v.legacy.leafKind = spec.legacyLeaf, "fq_codel"
			v.legacy.ipv4, v.legacy.ipv6 = true, true
			v.legacy.oldIPv4, v.legacy.oldIPv6 = true, true
		case "active":
			v.target.class = HTBClassStat{HandleRaw: 0x18010, RateBps: uint64(min(root, max(20000, root/4))) * 125, CeilBps: uint64(root) * 125}
			v.target.leafHandle, v.target.leafKind = spec.leafHandle, "fq_codel"
			v.target.ipv4, v.target.ipv6 = true, true
		}
		if spec.unfinishedClass != nil {
			// 独占 ADD 后的中间读回。实际内核的 ACK/速率由隔离来宾单独核实。
			v.target.class = HTBClassStat{HandleRaw: 0x18010, ParentRaw: rtnlHtbRootCls, RateBps: uint64(min(root, max(20000, root/4))) * 125, CeilBps: uint64(root) * 125}
		}
		return v, nil
	}
}

func TestExpress620MigrateFWOnlyWhenMatched(t *testing.T) {
	s := expressSide{iface: "wlan2", idx: 9, root: 12500000, bg: 10625000, enable: true,
		spec: v6SpecialClassSpec{classID: 0x18010, leafHandle: v6ExpressLeafDown, mark: v6ExpressDefaultMark, mask: v6SpecialFilterMask, prio4: 4, prio6: 5}}
	s.before.root.CeilBps = s.root
	s.before.def.CeilBps, s.before.def.RateBps = s.bg, s.bg
	p := &s.before.target
	p.class = HTBClassStat{HandleRaw: 0x18010, RateBps: s.root / 4, CeilBps: s.root}
	p.ipv4, p.ipv6 = true, true
	p.leafHandle, p.leafKind = v6ExpressLeafDown, "fq_codel"
	if !s.satisfied(s.before) {
		t.Fatal("符合目标的双栈类未通过")
	}
	p.oldIPv6 = true
	if s.satisfied(s.before) {
		t.Fatal("未迁移的旧 IPv6 FW 被误判符合目标")
	}
	_, lines := s.plan(t.TempDir(), -1, 1)
	got := strings.Join(lines, "\n")
	if strings.Contains(got, "protocol ip ") || !strings.Contains(got, "filter del dev wlan2 parent 1: protocol ipv6 prio 5 handle 0x1000000 fw") ||
		!strings.Contains(got, "filter replace dev wlan2 parent 1: protocol ipv6 prio 5 handle 0x1000000/0x3800000 fw flowid 1:8010") || strings.Contains(got, "class del") {
		t.Fatal(got)
	}
}

func TestExpress620MultipleTargetsAndStableDegradation(t *testing.T) {
	h := dpTierHooks{
		expressTargets: func(dir, primary string) ([]V6ManagedDownstream, error) {
			return []V6ManagedDownstream{
				{Name: primary, Ifindex: 7, ShapeEnabled: true}, {Name: "wlan3", Ifindex: 8, ShapeEnabled: true},
				{Name: "wlan4", Ifindex: 9, ShapeEnabled: false}, {Name: "rndis0", Ifindex: 10, ShapeEnabled: true},
			}, nil
		},
		ownedRoot: func(dir, iface string, idx int) bool { return idx == 7 || idx == 8 },
	}
	ds, err := expressDownstreams(h, t.TempDir(), "wlan2", 7)
	if err != nil || len(ds) != 2 || ds[1].Name != "wlan3" {
		t.Fatal(ds, err)
	}
	if _, err := expressDownstreams(h, t.TempDir(), "wlan2", 8); err == nil {
		t.Fatal("accepted replaced hotspot")
	}
	r := restoreFinalizeResult{RootVerified: true, ExpressDownOnly: true, Errors: []string{"upstream"}}
	if !r.onlyExpressDownstream() {
		t.Fatal("unexpected repeated repair")
	}
	r.IfindexChanged = true
	if r.onlyExpressDownstream() {
		t.Fatal("interface changed, recovery required")
	}
	r.IfindexChanged = false
	r.addErr("secondary error")
	if r.onlyExpressDownstream() {
		t.Fatal("unrelated errors cannot be suppressed")
	}
}
