//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 构造原始 RTM_NEWTFILTER，走真实入口解码。
func shaperMirred(t *testing.T, kind string, proto, priority uint16, narrow bool) tcIngressFilter {
	mirred := make([]byte, 28)
	binary.LittleEndian.PutUint32(mirred[8:], 4)
	binary.LittleEndian.PutUint32(mirred[20:], 1)
	binary.LittleEndian.PutUint32(mirred[24:], hnc07Up)
	act := rtnlPutAttrString(nil, 1, "mirred")
	act = rtnlPutAttr(act, 2|0x8000, rtnlPutAttr(nil, 2, mirred))
	var opts []byte
	attr := uint16(2)
	if kind == "u32" {
		attr = 7
		selector := make([]byte, rtnlU32SelHdrSize+rtnlU32KeySize)
		selector[0], selector[2] = rtnlTcU32Terminal, 1
		if narrow {
			binary.LittleEndian.PutUint32(selector[16:], 0xffffffff)
			copy(selector[20:24], []byte{192, 168, 43, 5})
			binary.LittleEndian.PutUint32(selector[24:], 12)
		}
		opts = rtnlPutAttr(nil, rtnlTcaU32Sel, selector)
	}
	opts = rtnlPutAttr(opts, attr|0x8000, rtnlPutAttr(nil, 1, act))
	attrs := rtnlPutAttr(rtnlPutAttrString(nil, rtnlTcaKind, kind), rtnlTcaOptions, opts)
	msg := rtnlBuildTCMsg(rtnlNewTFilter, rtnlFMulti, 1, hnc07Down, 1, 0xfffffff2, uint32(priority)<<16|uint32(rtnlHtons(proto)), attrs)
	var filters []tcIngressFilter
	if _, err := parseIngressFilterChunk(msg, 1, hnc07Down, &filters); err != nil || len(filters) != 1 {
		t.Fatalf("invalid fixture %v", err)
	}
	return filters[0]
}

func TestShaperIFBNeedsFullCoverage(t *testing.T) {
	all := shaperMirred(t, "matchall", rtnlEthPAll, 2, false)
	v4 := shaperMirred(t, "u32", rtnlEthPIP, 2, false)
	v6 := shaperMirred(t, "u32", rtnlEthPIPv6, 3, false)
	narrow := shaperMirred(t, "u32", rtnlEthPIP, 2, true)
	narrow6 := shaperMirred(t, "u32", rtnlEthPIPv6, 3, true)
	arp := shaperMirred(t, "matchall", 0x0806, 2, false)
	wrong := all
	wrong.redirect++
	oldResolve := nlResolveIfaceIndexFn
	t.Cleanup(func() { nlResolveIfaceIndexFn = oldResolve })
	nlResolveIfaceIndexFn = newHNC07Kernel().resolve
	oldRead, oldLink, oldStack := nlReadIngressFiltersFn, nlLimitLinkUpFn, ipv6StackStateFn
	t.Cleanup(func() { nlReadIngressFiltersFn, nlLimitLinkUpFn, ipv6StackStateFn = oldRead, oldLink, oldStack })
	nlLimitLinkUpFn = func(i int) bool { return i == hnc07Up }
	for _, tc := range []struct {
		name  string
		fs    []tcIngressFilter
		valid bool
	}{
		{"all", []tcIngressFilter{all}, true}, {"dual", []tcIngressFilter{v4, v6}, true},
		{"v4", []tcIngressFilter{v4}, false}, {"source4", []tcIngressFilter{narrow, v6}, false},
		{"source6", []tcIngressFilter{v4, narrow6}, false}, {"arp", []tcIngressFilter{arp}, false},
		{"target", []tcIngressFilter{wrong}, false}, {"empty", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nlReadIngressFiltersFn = func(int) ([]tcIngressFilter, error) { return tc.fs, nil }
			ipv6StackStateFn = func() string { return fwStackEnabled }
			var lines []string
			summarizeIngressFilters(tc.fs, &lines)
			_, summaryOK := parseIngressPrioLayout(strings.Join(lines, "\n"))
			if nativeIFBPathReady(hnc07Down, hnc07Up) != tc.valid || summaryOK != tc.valid {
				t.Fatalf("入口判定错误 %v, %v", tc.fs, lines)
			}
			if tc.name == "v4" {
				ipv6StackStateFn = func() string { return fwStackDisabled }
				if !nativeIFBPathReady(hnc07Down, hnc07Up) {
					t.Fatal("纯 IPv4 应保留")
				}
			}
		})
	}
}

func TestShaperMarkerTransaction(t *testing.T) {
	dir := t.TempDir()
	if e := os.Mkdir(filepath.Join(dir, "run"), 0700); e != nil {
		t.Fatal(e)
	}
	r := htbShaperRequest{iface: "wlan2", downIdx: 5, ifbIdx: 6, downKbps: 3000, upKbps: 1000, profile: globalShaperProfile{dir: dir}}
	old := filepath.Join(dir, "run", "tc_shaper_active_wlan2")
	writeFileT(t, old, "4\n")
	f := errors.New("模拟子树核验失败")
	err := r.withShaperMarkers(func(save func() error) error {
		if e := save(); e != nil {
			return e
		}
		if !shaperParticipated(dir, "wlan2", 5) || !shaperParticipated(dir, "ifb0", 6) {
			t.Fatal("漏记")
		}
		return f
	})
	if err != f || !shaperParticipated(dir, "wlan2", 4) || shaperParticipated(dir, "ifb0", 6) {
		t.Fatalf("未恢复原代次 %v", err)
	}
	if err := r.withShaperMarkers(func(save func() error) error { return save() }); err != nil {
		t.Fatal(err)
	}
	r.upKbps = 0
	if err := r.withShaperMarkers(func(save func() error) error { return save() }); err != nil {
		t.Fatal(err)
	}
	if !shaperParticipated(dir, "wlan2", 5) || shaperParticipated(dir, "ifb0", 6) {
		t.Fatal("退为下行")
	}
	for _, raw := range []string{"unknown", "05", "2147483648", " 4", "4\n\n"} {
		writeFileT(t, old, raw)
		if err := r.withShaperMarkers(func(save func() error) error { t.Fatalf("无效代次 %q 应提前失败", raw); return nil }); err == nil {
			t.Fatalf("凭据 %q 损坏未阻止写入", raw)
		}
	}
}

func TestShaperMultiWiFiBudgetAndRecovery(t *testing.T) {
	for _, tc := range []string{
		"both", "secondary-renewed", "missing-down", "missing-up", "primary-missing-down", "primary-missing-up",
		"ingress-lost-after-write", "switch-stable", "switch-generation", "switch-removed",
		"switch-owner", "restart-off", "ingress-replaced",
	} {
		t.Run(tc, func(t *testing.T) {
			dir := hnc07Env(t, false, "0", "0")
			s := &server{hncDir: dir}
			t.Cleanup(func() { rootShaperArbiterRegistry.Delete(s); InvalidateDataplaneReconcileNative(dir, "") })
			k := newHNC07Kernel()
			k.idx["wlan3"] = 15
			k.put(15, 1, DefaultHTBRootRateBps)
			inputs := []V6IfaceProbeInput{
				{Name: "wlan2", Ifindex: hnc07Down, OperUp: true, IPv4CIDRs: []string{"192.168.43.1/24"}},
				{Name: "wlan3", Ifindex: 15, OperUp: true, IPv4CIDRs: []string{"192.168.44.1/24"}},
				{Name: "rndis0", Ifindex: 16, OperUp: true, IPv4CIDRs: []string{"192.168.47.1/24"}},
				{Name: "wlan4", Ifindex: 17, OperUp: true, MasterBridge: "wlan2", IPv4CIDRs: []string{"192.168.43.1/24"}},
			}
			hnc07Install(t, k)
			oi, or := v6CollectProbeInputsFn, nlResolveIfaceIndexFn
			t.Cleanup(func() { v6CollectProbeInputsFn, nlResolveIfaceIndexFn = oi, or })
			v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput { return inputs }
			nlResolveIfaceIndexFn = k.resolve
			missing, missingIdx := "wlan3", 15
			problem := strings.TrimPrefix(tc, "primary-")
			if problem != tc {
				missing, missingIdx = "wlan2", hnc07Down
			}
			for _, d := range inputs[:2] {
				if d.Ifindex == missingIdx && problem == "missing-down" {
					continue
				}
				writeFileT(t, filepath.Join(dir, "run", "tc_root_owned_"+d.Name), d.Name)
				writeFileT(t, filepath.Join(dir, "run", "tc_ifindex_"+d.Name), fmt.Sprint(d.Ifindex))
			}
			writeFileT(t, filepath.Join(dir, "run", "capabilities.json"), `{"ifb_supported":true,"uplink_supported":true,"uplink_mode":"ifb_htb"}`)
			writes := 0
			failSwitch, lostOwner := false, false
			withMockDPTierHooks(t, func(h *dpTierHooks) {
				h.shaperTargets = v6WiFiTargets
				h.ifaceIndex = k.resolve
				h.ownedRoot = func(_, name string, idx int) bool {
					return idx > 0 && !(name == missing && (problem == "missing-down" || lostOwner))
				}
				h.ifbPathReady = func(d, u int) bool {
					return u > 0 && u == k.idx["ifb0"] && (d != missingIdx || (problem != "missing-up" && (problem != "ingress-lost-after-write" || writes == 0)))
				}
				h.openSocket = func() (int, error) { return -1, fmt.Errorf("使用真实批次计划") }
				h.resolveBin = func(string) string { return "/fixture/tc" }
				h.runTier3Cmd = func(_ string, _ []string, buf []byte) error {
					if failSwitch {
						failSwitch = false
						switch problem {
						case "switch-owner":
							lostOwner = true
							for _, marker := range []string{"tc_root_owned_wlan3", "tc_shaper_active_wlan3"} {
								if err := os.Remove(filepath.Join(dir, "run", marker)); err != nil {
									return err
								}
							}
						case "switch-generation":
							inputs[1].Ifindex, k.idx["wlan3"] = hnc07NewIdx, hnc07NewIdx
							k.put(hnc07NewIdx, 1, DefaultHTBRootRateBps)
						case "switch-removed":
							inputs = inputs[:1]
							delete(k.idx, "wlan3")
						}
						return errors.New("接管时批次未提交")
					}
					for _, line := range strings.Split(strings.TrimSpace(string(buf)), "\n") {
						var dev string
						var rate int
						if n, _ := fmt.Sscanf(line, "class replace dev %s parent 1: classid 1:1 htb rate %dkbit", &dev, &rate); n != 2 {
							return fmt.Errorf("未知计划 %s", line)
						}
						i, e := k.resolve(dev)
						if e != nil {
							return e
						}
						writes++
						k.put(i, 1, kbpsToBytesPerSec(rate))
					}
					return nil
				}
			})
			notified := -1
			s.shaperArbiter().expressNotifyFn = func(down, up int) { notified = down }
			rr := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "13001kbit", "rate_up": "7mbit"})
			t.Logf("receipt=%+v bytes/s=%d + %d / %d", rr, k.rate(hnc07Down, 1), k.rate(15, 1), k.rate(hnc07Up, 1))
			switch problem {
			case "secondary-renewed":
				if rr.Status != actionStatusVerified || !rr.OK {
					t.Fatal(rr)
				}
				a := s.shaperArbiter()
				before := a.liveSnapshot()
				k.mu.Lock()
				k.idx["wlan3"] = hnc07NewIdx
				k.mu.Unlock()
				now := a.liveSnapshot()
				d, u := a.EffectiveRateKbps()
				if before.EffectiveDownKbps != 13001 || before.rootScope.confirmed["wlan3"] != 15 || now.ShaperStatus != actionStatusPartial || now.EffectiveDownKbps != 6501 || d != 6501 || now.EffectiveUpKbps != 0 || u != 0 {
					t.Fatalf("副口换代后应只保留主口下行，实际 %d/%d，调度 %d/%d，状态 %s", now.EffectiveDownKbps, now.EffectiveUpKbps, d, u, now.ShaperStatus)
				}
				return
			case "switch-stable", "switch-generation", "switch-removed", "switch-owner":
				if rr.Status != actionStatusVerified || !rr.OK {
					t.Fatal(rr)
				}
				s.autorate = newAutorateCtl(dir)
				s.autorate.bindServer(s)
				setAutoRates(t, s, 9, 9, 3, 3)
				original := writes
				failSwitch = true
				r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "autorate_enabled": "false", "rate_down": "18mbit"})
				if r.OK || !s.autorate.Snapshot().Enabled || !newAutorateCtl(dir).Config().Enabled {
					t.Fatal("接管失败时应保留动态配置", r)
				}
				if problem == "switch-stable" {
					if r.Steps["rollback"] != actionStepVerified || k.rate(15, 1) != 4500*125 {
						t.Fatal("同代同主的队列应能恢复", r)
					}
				} else if r.Status != actionStatusPartial || r.Steps["rollback"] == actionStepVerified || writes != original {
					t.Fatalf("次口变化后不应把旧目标重放到新树，补偿写入 %d 次，新树速率 %d B/s，结果 %+v", writes-original, k.rate(hnc07NewIdx, 1), r)
				}
				return
			case "restart-off":
				if rr.Status != actionStatusVerified || !rr.OK {
					t.Fatal(rr)
				}
				// 仅重启 HTTPD 后导入关闭总控的配置，热启动保留了内核树和活动代次。
				restarted := &server{hncDir: dir}
				t.Cleanup(func() { rootShaperArbiterRegistry.Delete(restarted) })
				hnc07WriteRules(t, dir, false, "0", "0")
				fin := finalizeDataplaneRestore(restarted, dir, hnc07Iface, hnc07Down)
				if !fin.OK || fin.Status != actionStatusVerified || k.rate(15, 1) != DefaultHTBRootRateBps || k.rate(hnc07Down, 1) != DefaultHTBRootRateBps || k.rate(hnc07Up, 1) != DefaultHTBRootRateBps {
					t.Fatalf("重启后残留总控，次口 %d B/s，结果 %+v", k.rate(15, 1), fin)
				}
				n := writes
				if check := finalizeDataplaneRestore(restarted, dir, hnc07Iface, hnc07Down); !check.OK || n != writes {
					t.Fatal("已清除的总控不应再写", check)
				}
				return
			case "ingress-replaced":
				if rr.Status != actionStatusVerified || !rr.OK {
					t.Fatal(rr)
				}
				now := time.Now()
				problem = "missing-up"
				s.retryDeferredRoot(now)
				if r, err := s.shaperArbiter().inspectApplied(hnc07Iface); err != nil || r.Status != actionStatusPartial || r.Steps["up"] != actionStepPartial {
					t.Errorf("次口导流丢失未纳入重试 %+v, %v", r, err)
				}
				problem = ""
				s.retryDeferredRoot(now.Add(time.Minute))
				if r, err := s.shaperArbiter().inspectApplied(hnc07Iface); err != nil || r.Status != actionStatusVerified {
					t.Fatal("补齐次口导流后仍未恢复", r, err)
				}
				return
			case "ingress-lost-after-write":
				if rr.Status == actionStatusVerified || rr.OK || writes == 0 {
					t.Fatal("导流丢失不可通过验收")
				}
				return
			case "missing-down", "missing-up":
				if rr.Status != actionStatusPartial || rr.Steps[strings.TrimPrefix(problem, "missing-")] != actionStepPartial || !strings.Contains(rr.Detail, missing) {
					t.Fatal("缺口未明确")
				}
				want := 6501
				if tc == "primary-missing-down" {
					want = 0
				}
				a := s.shaperArbiter()
				if d, _ := a.EffectiveRateKbps(); d != want || notified != want || !strings.Contains(a.Snapshot().ActiveLimiterReason, missing) {
					t.Errorf("缺口未传到护航或实时页，主口 %d，通知 %d，说明 %q", d, notified, a.Snapshot().ActiveLimiterReason)
				}
				problem = ""
				k.put(missingIdx, 1, DefaultHTBRootRateBps)
				s.retryDeferredRoot(time.Now())
				if d, u := a.EffectiveRateKbps(); d != 6501 || u != 7000 || notified != 6501 || strings.Contains(a.Snapshot().ActiveLimiterReason, "未覆盖") {
					t.Errorf("补齐后未恢复 %d/%d，通知 %d", d, u, notified)
				}
				return
			}
			if rr.Status != actionStatusVerified || !rr.OK || k.rate(15, 1) != 6500*125 || k.rate(hnc07Down, 1) != 6501*125 || k.rate(hnc07Up, 1) != 7000*125 {
				t.Fatal("双口总额或 IFB 共享错误")
			}
			primary, _ := s.shaperArbiter().EffectiveRateKbps()
			if primary != 6501 || s.shaperArbiter().Snapshot().EffectiveDownKbps != 13001 {
				t.Fatalf("主口护航预算不应占用全局 %d", primary)
			}
			now := time.Now()
			old := writes
			s.retryDeferredRoot(now)
			if old != writes {
				t.Fatal("稳定拓扑不应重复写队列")
			}
			k.idx["ifb0"] = hnc07NewIdx
			k.put(hnc07NewIdx, 1, DefaultHTBRootRateBps)
			s.retryDeferredRoot(now.Add(time.Minute))
			if k.rate(hnc07NewIdx, 1) != 7000*125 {
				t.Errorf("热点未变时新 IFB 未重获上行目标，实际 %d B/s", k.rate(hnc07NewIdx, 1))
			}
			now = now.Add(time.Minute)
			writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan3\n")
			writeFileT(t, filepath.Join(dir, "run", "iface_detect.json"), `{"iface":"wlan3"}`)
			s.retryDeferredRoot(now.Add(time.Minute))
			if k.rate(15, 1) != 6501*125 || k.rate(hnc07Down, 1) != 6500*125 {
				t.Fatal("换主口未重新分配")
			}
			inputs = inputs[1:3]
			s.retryDeferredRoot(now.Add(2 * time.Minute))
			if k.rate(15, 1) != 13001*125 {
				t.Fatal("单口未恢复全额")
			}
		})
	}
}

func TestShaperRateBoundaryBothUnits(t *testing.T) {
	for _, c := range []struct {
		rate string
		kbps int
	}{
		{"63kbit", 0}, {"64kbit", 64}, {"9999999kbit", 9999999}, {"10000000kbit", 10000000},
		{"10000001kbit", 10000001}, {"10485759kbit", 10485759}, {"10485760kbit", 10485760},
		{"10485761kbit", 0}, {"10485mbit", 10485000}, {"10486mbit", 0},
	} {
		t.Run(c.rate, func(t *testing.T) {
			s, k := shaperFixture(t, true)
			before, _ := readStaticShaperDiskBps(s.hncDir)
			r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": c.rate, "rate_up": "0"})
			after, _ := readStaticShaperDiskBps(s.hncDir)
			if r.OK != (c.kbps > 0) || (!r.OK && after != before) || (r.OK && (k.rate(hnc07Down, 1) != uint64(c.kbps)*125 || after != int64(c.kbps)*125)) {
				t.Fatalf("rate=%s disk=%d/%d result=%+v", c.rate, before, after, r)
			}
		})
	}
}

func TestHotspotIfaceRejectsNonWiFiAndShowsOldPreference(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "")
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{},"hotspot_iface":"rndis0"}`)
	writeFileT(t, filepath.Join(dir, "run", "iface_detect.json"), fmt.Sprintf(`{"override":"wlan0","override_state":"invalid","iface":"ap0","ts":%d}`, time.Now().Unix()))
	if got := config620(&server{hncDir: dir, jsonCache: newJSONFileCache()}); got["hotspot_iface_invalid"] != true || got["hotspot_iface"] != "rndis0" {
		t.Fatal("配置接口没有保留并标记旧偏好", got)
	}
	if !hotspotPreferenceInvalid(dir, "rndis0") || !hotspotPreferenceInvalid(dir, "wlan0") || hotspotPreferenceInvalid(dir, "ap0") {
		t.Fatal("失效偏好提示有误")
	}
	old := v6CollectProbeInputsFn
	t.Cleanup(func() { v6CollectProbeInputsFn = old })
	v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput {
		return []V6IfaceProbeInput{{Name: "wlan0", IsDefaultWAN: true}, {Name: "wlan7", MasterBridge: "ap_br_wlan2"}, {Name: "specialAP", ConfirmedAP: true, OperUp: true, Ifindex: 16, IPv4CIDRs: []string{"192.168.55.1/24"}}}
	}
	for _, name := range []string{"rndis0", "ncm0", "bt-pan", "eth0", "wlan0", "wlan7", "not valid"} {
		r := actionHotspotIfaceSet(dir, map[string]string{"iface": name})
		m, err := readControlRules(dir, nil)
		if r.OK || err != nil || m["hotspot_iface"] != "rndis0" {
			t.Fatalf("无效偏好 %s 修改配置 %+v", name, r)
		}
	}
	for _, name := range []string{"specialAP", "ap0", "auto"} {
		r := actionHotspotIfaceSet(dir, map[string]string{"iface": name})
		if !r.OK {
			t.Fatalf("有效偏好 %s 被拒 %+v", name, r)
		}
	}
}

func TestShaperBackupReportsMissingWiFiPorts(t *testing.T) {
	for _, dir := range []string{"down", "up"} {
		t.Run(dir, func(t *testing.T) {
			s, k := autoRestoreFixture(t)
			s.shaperArbiter().applyHook = nil
			hnc07WriteRules(t, s.hncDir, true, "10mbit", "3mbit")
			b := policyBundle(t, s.hncDir)
			k.idx["wlan3"] = 15
			k.put(hnc07Down, 1, 5000*125)
			k.put(hnc07Up, 1, 3000*125)
			k.put(15, 1, 5000*125)
			if dir == "down" {
				k.put(15, 1, DefaultHTBRootRateBps)
			}
			missing := true
			withMockDPTierHooks(t, func(h *dpTierHooks) {
				h.ifaceIndex = k.resolve
				h.shaperTargets = func(_, _ string) []V6ManagedDownstream {
					return []V6ManagedDownstream{{Name: "wlan2", Ifindex: hnc07Down, ShapeEnabled: true}, {Name: "wlan3", Ifindex: 15, ShapeEnabled: true}}
				}
				h.ownedRoot = func(_, _ string, idx int) bool { return idx > 0 && !(missing && idx == 15 && dir == "down") }
				h.ifbPathReady = func(d, u int) bool { return u == hnc07Up && !(missing && d == 15 && dir == "up") }
			})
			writeStub(t, s.hncDir, "tc_manager.sh", "echo GLOBAL_SHAPER_MISSING="+dir+" wlan3 15\necho GLOBAL_SHAPER=partial\nexit 8\n")
			r := policyBackupPost(t, s, b)
			if r["status"] != "partial" || !strings.Contains(fmt.Sprint(r["warnings"]), "全局整形") {
				t.Errorf("次口仍有缺口却未报告等待同步 %+v", r)
			}
			missing = false
			k.put(15, 1, 5000*125)
			writeStub(t, s.hncDir, "tc_manager.sh", "echo GLOBAL_SHAPER=on down=10mbit up=3mbit\n")
			if retry := policyBackupPost(t, s, b); retry["status"] != "applied" {
				t.Fatalf("补齐两个入口后恢复失败 %+v", retry)
			}
		})
	}
}

func TestShaperScriptCreatesIFB(t *testing.T) {
	s, k := shaperFixture(t, true)
	s.shaperArbiter().applyHook = nil
	dir := s.hncDir
	writeFileT(t, filepath.Join(dir, "run", "native_dp.disabled"), "")
	writeFileT(t, filepath.Join(dir, "run", "capabilities.json"), `{"ifb_supported":true,"uplink_supported":true,"uplink_mode":"ifb_htb"}`)
	log := filepath.Join(dir, "run", "apply-count")
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(name string) (int, error) {
			if name == "ifb0" {
				if _, err := os.Stat(log); err != nil {
					return 0, err
				}
			}
			return k.resolve(name)
		}
	})
	k.put(hnc07Up, 1, 3000*125)
	writeStub(t, dir, "tc_manager.sh", "echo applied >> \"$HNC_DIR/run/apply-count\"\necho GLOBAL_SHAPER=on down=11mbit up=3mbit\n")
	r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "11mbit", "rate_up": "3mbit"})
	if !r.OK || r.Status != actionStatusVerified {
		t.Fatal("首次建立 IFB 应能核验", r)
	}
	now := time.Now()
	s.retryDeferredRoot(now)
	if data, err := os.ReadFile(log); err != nil || string(data) != "applied\n" {
		t.Fatalf("新建上行稳定后不应重复提交 %q %v", data, err)
	}
	k.idx["ifb0"] = hnc07NewIdx
	k.put(hnc07NewIdx, 1, 3000*125)
	s.retryDeferredRoot(now.Add(time.Minute))
	if data, err := os.ReadFile(log); err != nil || string(data) != "applied\napplied\n" {
		t.Fatalf("首次由脚本建树后更换 IFB，遗漏重放 %q %v", data, err)
	}
}

func TestShaperPartialScriptBindsNewIFB(t *testing.T) {
	for _, delayed := range []bool{false, true} {
		t.Run(fmt.Sprintf("delayed_%t", delayed), func(t *testing.T) {
			s, k := shaperFixture(t, true)
			a := s.shaperArbiter()
			a.applyHook = nil
			dir := s.hncDir
			writeFileT(t, filepath.Join(dir, "run", "native_dp.disabled"), "1")
			created := filepath.Join(dir, "run", "created")
			k.idx["wlan3"] = 15
			k.put(15, 1, 5500*125)
			k.put(hnc07Down, 1, 5500*125)
			k.put(hnc07Up, 1, 3000*125)
			withMockDPTierHooks(t, func(h *dpTierHooks) {
				h.ifaceIndex = func(name string) (int, error) {
					if name == "ifb0" {
						if _, err := os.Stat(created); err != nil {
							return 0, err
						}
						if delayed {
							delayed = false
							return 0, errors.New("首次读取 IFB 编号暂时失败")
						}
					}
					return k.resolve(name)
				}
				h.shaperTargets = func(string, string) []V6ManagedDownstream {
					return []V6ManagedDownstream{{Name: "wlan2", Ifindex: hnc07Down, ShapeEnabled: true}, {Name: "wlan3", Ifindex: 15, ShapeEnabled: true}}
				}
				h.ifbPathReady = func(d, u int) bool { return u == hnc07Up && d == hnc07Down }
			})
			writeStub(t, dir, "tc_manager.sh", "touch \"$HNC_DIR/run/created\"\necho GLOBAL_SHAPER_MISSING=up wlan3 15\necho GLOBAL_SHAPER=partial\nexit 8\n")
			r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "11mbit", "rate_up": "3mbit"})
			if !r.OK || r.Status != actionStatusPartial || a.liveSnapshot().EffectiveUpKbps != 3000 {
				t.Fatal("主口应已接入新建的 IFB", r)
			}
			k.idx["ifb0"] = hnc07NewIdx
			k.put(hnc07NewIdx, 1, DefaultHTBRootRateBps)
			snap := a.liveSnapshot()
			d, u := a.EffectiveRateKbps()
			if snap.EffectiveDownKbps != 11000 || snap.EffectiveUpKbps != 0 || d != 5500 || u != 0 {
				t.Fatalf("IFB 换代后应仅保留下行，实时 %d/%d，护航 %d/%d", snap.EffectiveDownKbps, snap.EffectiveUpKbps, d, u)
			}
		})
	}
}

func TestShaperUploadOnlyBindsDelayedPort(t *testing.T) {
	for _, name := range []string{hnc07Iface, "ifb0"} {
		t.Run(name, func(t *testing.T) {
			s, k := shaperFixture(t, true)
			a := s.shaperArbiter()
			a.applyHook = nil
			dir := s.hncDir
			writeFileT(t, filepath.Join(dir, "run", "native_dp.disabled"), "1")
			k.put(hnc07Down, 1, DefaultHTBRootRateBps)
			k.put(hnc07Up, 1, 3000*125)
			log := filepath.Join(dir, "run", "apply-count")
			withMockDPTierHooks(t, func(h *dpTierHooks) {
				delayIFB := name == "ifb0"
				h.ifaceIndex = func(dev string) (int, error) {
					if dev == name {
						if _, err := os.Stat(log); err != nil {
							return 0, err
						}
						if delayIFB {
							delayIFB = false
							return 0, errors.New("IFB 编号暂不可读")
						}
					}
					return k.resolve(dev)
				}
			})
			writeStub(t, dir, "tc_manager.sh", "echo applied >> \"$HNC_DIR/run/apply-count\"\necho GLOBAL_SHAPER=on down=0 up=3mbit\n")
			r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_up": "3mbit"})
			if !r.OK || r.Status != actionStatusVerified || a.liveSnapshot().EffectiveUpKbps != 3000 {
				t.Fatalf("上传入口应在读回时得到核验 %+v", r)
			}
			s.retryDeferredRoot(time.Now())
			if data, err := os.ReadFile(log); err != nil || string(data) != "applied\n" {
				t.Errorf("已核验的上行无需重复提交 %q %v", data, err)
			}
			k.idx[name] = hnc07NewIdx
			snap := a.liveSnapshot()
			if _, up := a.EffectiveRateKbps(); snap.ShaperStatus != actionStatusPartial || snap.EffectiveUpKbps != 0 || up != 0 {
				t.Errorf("上传入口换代后仍保留旧回执，实时 %d，护航 %d", snap.EffectiveUpKbps, up)
			}
		})
	}
}
