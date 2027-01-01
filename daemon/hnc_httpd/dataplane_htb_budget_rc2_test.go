//go:build linux || android

package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestHTBBudgetDefaultModeAndSpecialCeilings(t *testing.T) {
	for _, rate := range []uint64{0, 63, 65, 125000, DefaultHTBRootRateBps} {
		if htbSharedDefault(HTBClassStat{RateBps: rate, CeilBps: DefaultHTBRootRateBps}) {
			t.Fatalf("未知保底 %d 被当作总控标记", rate)
		}
	}
	for _, entry := range []struct {
		minor      uint16
		ceil, rate uint64
		prio       uint32
	}{
		{v6ExpressClassMinor, 125000, 125000, 0},
		{v6ExpressClassMinor, 12500000, 3125000, 0},
		{v6ExpressClassMinor, 5000000, 2500000, 0},
		{v6LeashClassMinor, 187500, 187500, 7},
		{rtnlDefMinor, 4250000, 4250000, 7},
	} {
		c := HTBClassStat{ParentRaw: rtnlHtbRootCls, HandleRaw: rtnlHtbRootMaj | uint32(entry.minor), RateBps: entry.rate, CeilBps: entry.ceil,
			Buffer: 777, CBuffer: 888, Prio: entry.prio, Quantum: 1514}
		n, changed := htbBudgetClass(c, true, 15.625)
		if !changed || n.RateBps != htbSharedRate || n.CeilBps != entry.ceil || n.CBuffer != c.CBuffer || n.Prio != entry.prio || n.Quantum != c.Quantum {
			t.Fatalf("不应更改独立上限和优先级 %+v -> %+v", c, n)
		}
		if _, changed := htbBudgetClass(n, true, 15.625); changed {
			t.Fatalf("重复改写 %+v", n)
		}
		if err := verifyHTBReset(map[string]HTBClassStat{"slot": n}); err == nil {
			t.Fatalf("撤限漏查 %+v", n)
		}
		z, changed := htbBudgetClass(n, false, 15.625)
		if !changed || z.RateBps != entry.rate || z.CeilBps != entry.ceil || z.CBuffer != c.CBuffer || z.Prio != entry.prio || z.Quantum != c.Quantum {
			t.Fatalf("撤限后额外变化 %+v -> %+v", c, z)
		}
	}
}

func TestHTBBudgetRequiresProvenLAN(t *testing.T) {
	for _, split := range []bool{false, true} {
		fixture := func() lanFastlaneSnapshot {
			v := lanReadbackFixture(t, split, "sfq")
			return lanFastlaneSnapshot{class: v.classes["1:fffe"], leaf: v.leaves[0], filters: v.filters}
		}
		if !fixture().privateLANOnly() {
			t.Fatal("原有局域网签名不应阻止开启总控")
		}
		for _, edit := range []func(*lanFastlaneSnapshot){
			func(s *lanFastlaneSnapshot) { s.class.CeilBps-- },
			func(s *lanFastlaneSnapshot) { s.class.RateBps-- },
			func(s *lanFastlaneSnapshot) { s.leaf.handle = 0 },
			func(s *lanFastlaneSnapshot) { s.leaf.kind = "netem" },
			func(s *lanFastlaneSnapshot) { s.filters = s.filters[1:] },
			func(s *lanFastlaneSnapshot) { s.filters[0].markMask = 0xffff0000 },
			func(s *lanFastlaneSnapshot) { s.filters[0].hasActions = true },
			func(s *lanFastlaneSnapshot) { s.filters = append(s.filters, s.filters[0]) },
			func(s *lanFastlaneSnapshot) { s.filters[len(s.filters)-1].selector = "" },
			func(s *lanFastlaneSnapshot) { s.filters[len(s.filters)-1].handle = 0 },
		} {
			s := fixture()
			edit(&s)
			if s.privateLANOnly() {
				t.Fatalf("未经核实的 1:fffe 不能豁免 %+v", s)
			}
		}
	}
}

func TestHTBBudgetReadbackIncludesWholeTree(t *testing.T) {
	k := newHNC07Kernel()
	delete(k.idx, "ifb0")
	hnc07Install(t, k)
	cs, err := k.dump(hnc07Down)
	if err != nil {
		t.Fatal(err)
	}
	root := cs["1:1"]
	root.HandleRaw, root.ParentRaw = rtnlHtbRootCls, rtnlTcHRoot
	cs["1:1"] = root
	nlDumpClassesForRuleFn = func(idx int) (map[string]HTBClassStat, error) { return cs, nil }
	check := func(kbps int, want string) {
		t.Helper()
		err, na := verifyRootShaperReadback(hnc07Iface, hnc07Down, ArbiterSnapshot{EffectiveDownKbps: kbps})
		if na || (want == "" && err != nil) || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("目标 %d 期望 %q 实际 %v 未核实 %v", kbps, want, err, na)
		}
	}
	const explicit = 1000000
	check(explicit, "1:9999")
	def := HTBClassStat{HandleRaw: rtnlHtbRootMaj | rtnlDefMinor, ParentRaw: rtnlHtbRootCls, RateBps: DefaultHTBRootRateBps, CeilBps: DefaultHTBRootRateBps}
	cs["1:9999"] = def
	check(explicit, "1:9999")
	check(0, "")
	shared, _ := htbBudgetClass(def, true, 15.625)
	cs["1:9999"] = shared
	check(explicit, "")
	check(0, "共享保底")
	dev := HTBClassStat{HandleRaw: 0x10005, ParentRaw: rtnlHtbRootCls, RateBps: DefaultHTBRootRateBps, CeilBps: DefaultHTBRootRateBps}
	cs["1:5"] = dev
	check(explicit, "超出")
	dev.RateBps, dev.CeilBps = 125000, 125000
	cs["1:5"] = dev
	check(explicit, "未切换")
	if _, exists, e := nlReadDeviceClassRate(hnc07Down, 5); e != nil || !exists {
		t.Fatalf("补偿基线无法读取 %v", e)
	}
	if e := nlVerifyDeviceClass(hnc07Down, 5, true, 125000); e == nil {
		t.Fatal("新设备保底未切换时错误确认")
	}
	dev.RateBps = htbSharedRate
	cs["1:5"] = dev
	check(explicit, "")
	if e := nlVerifyDeviceClass(hnc07Down, 5, true, 125000); e != nil {
		t.Fatal(e)
	}
	cs["1:a015"] = HTBClassStat{HandleRaw: 0x1a015, ParentRaw: dev.HandleRaw, RateBps: 125001, CeilBps: 125001}
	check(explicit, "超出")
}

func TestHTBBudgetDeferredUploadRestore(t *testing.T) {
	s, k := shaperFixture(t, false)
	k.idx["ifb0"] = hnc07Up // 接口名还在，但当前没有上传整形能力，残留值不属于此次下发。
	k.put(hnc07Up, 1, 125000)
	r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "20mbit", "rate_up": "5mbit"})
	if !r.OK || r.Status != actionStatusPartial || r.Steps["up"] != actionStepUnsupported || r.Steps["down"] != actionStepVerified {
		t.Fatalf("挂起期间的动作 %+v", r)
	}
	res := finalizeDataplaneRestore(s, s.hncDir, hnc07Iface, hnc07Down)
	if !res.OK || res.Status != actionStatusPartial || res.RootErr != "" || !res.RootVerified || !strings.Contains(res.Detail, "等待上传") {
		t.Fatalf("挂起期间误报恢复结果 %+v", res)
	}
	if d, u := readStaticShaperDiskBps(s.hncDir); d != 2500000 || u != 625000 || k.rate(hnc07Up, 1) != 125000 {
		t.Fatalf("原目标或未接管的上行发生变化 %d/%d", d, u)
	}
	writeFileT(t, filepath.Join(s.hncDir, "run", "capabilities.json"), `{"ifb_supported":true,"uplink_supported":true}`)
	res = finalizeDataplaneRestore(s, s.hncDir, hnc07Iface, hnc07Down)
	if !res.OK || res.Status != actionStatusVerified || !res.RootVerified || k.rate(hnc07Up, 1) != 625000 {
		t.Fatalf("能力恢复后没有补齐上行 %+v", res)
	}
}

func TestHTBBudgetIncompleteRollbackStopsRetry(t *testing.T) {
	a := &DataplaneActor{nlFD: -1}
	attempts := 0
	h := defaultDPTierHooks()
	h.openSocket = func() (int, error) { return 123, nil }
	h.closeSocket = func(int) {}
	err := a.runWithPersistentSocket(h, func(fd int) error {
		attempts++
		return errors.Join(errors.New("写入时根代次改变"), errHTBIncompleteRollback)
	})
	if attempts != 1 || !errors.Is(err, errHTBIncompleteRollback) {
		t.Fatalf("不确定的补偿不应重试 %d %v", attempts, err)
	}
}

func TestHTBBudgetIncompleteRollbackRestoresDesiredSettingsOnly(t *testing.T) {
	s, _ := shaperFixture(t, true)
	arb := s.shaperArbiter()
	calls := 0
	arb.applyHook = func(string, bool, int, int, bool) error {
		calls++
		return errHTBIncompleteRollback
	}
	r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "20mbit", "rate_up": "5mbit"})
	if r.OK || r.Status != actionStatusPartial || r.Steps["rollback"] != actionStepFailed || calls != 1 {
		t.Fatalf("不得自动覆盖已移交的数据面，提交 %d 次，返回 %+v", calls, r)
	}
	d, u := readStaticShaperDiskBps(s.hncDir)
	if d != 1375000 || u != 0 || arb.staticDown != 11 || arb.staticUp != 0 {
		t.Fatalf("未恢复旧静态目标 %d/%d %v/%v", d, u, arb.staticDown, arb.staticUp)
	}
}

func TestHTBBudgetReconnectPreservesReadbackState(t *testing.T) {
	a := &DataplaneActor{nlFD: -1, reconcileMap: make(map[string]string)}
	dir := setupNativeTierTestEnv(t, hnc07Iface)
	k := newHNC07Kernel()
	r := htbShaperRequest{profile: globalShaperProfile{dir: dir}, iface: hnc07Iface, downIdx: hnc07Down, ifbIdx: hnc07Up, downKbps: 10000, upKbps: 1000}
	// 真实的提交路径会核验写后的双向接口代次并保存活动凭据。只给本地
	// actor 提供虚拟接口和套接字，意外进入批处理时也不能执行系统 tc。
	h := dpTierHooks{ifaceIndex: k.resolve}
	h.shaperTargets = func(string, string) []V6ManagedDownstream {
		return []V6ManagedDownstream{{Name: hnc07Iface, Ifindex: hnc07Down, ShapeEnabled: true}}
	}
	h.ifbPathReady = func(down, up int) bool { return down == hnc07Down && up == hnc07Up }
	h.resolveBin = func(string) string { return "/fixture/tc" }
	h.runTier3Cmd = func(string, []string, []byte) error { return errors.New("重连不应触发 tc 批处理") }
	opens, closes := 0, 0
	h.openSocket = func() (int, error) { opens++; return 122 + opens, nil }
	h.closeSocket = func(int) { closes++ }
	reads, writes := 0, 0
	h.reconcileShaper = func(_ htbShaperRequest, fd int, write func(bool) error) error {
		reads++
		if reads == 2 {
			return errors.New("本轮快照中断")
		}
		if fd != 122+opens {
			t.Fatalf("未使用当前套接字 %d，已打开 %d 次", fd, opens)
		}
		return write(reads > 1)
	}
	h.tuneShaperOnSock = func(_ globalShaperProfile, fd, down int, downBps uint64, up int, upBps uint64) (int, error) {
		writes++
		if fd != 123 || down != hnc07Down || up != hnc07Up || downBps != 1250000 || upBps != 125000 {
			t.Fatalf("根类写入错误 fd=%d 下行 %d/%d 上行 %d/%d", fd, down, downBps, up, upBps)
		}
		return 2, nil
	}
	for i := 0; i < 2; i++ {
		if err := r.bindPorts(h, r.downIdx); err != nil {
			t.Fatal(err)
		}
		if err := a.commitGlobalShaper(h, r); err != nil {
			t.Fatal(err)
		}
	}
	st := a.Status()
	if reads != 3 || writes != 1 || st.DedupHits != 1 || st.GlobalDownKbps != r.downKbps || st.GlobalUpKbps != r.upKbps || st.ShaperBackend != "netlink_htb" {
		t.Fatalf("重连后丢失有效状态，读 %d 写 %d %+v", reads, writes, st)
	}
	if opens != 2 || closes != 1 || st.Fallbacks != 0 || st.Tier3BatchCommits != 0 {
		t.Fatalf("重连次数或后端异常，开 %d 关 %d %+v", opens, closes, st)
	}
	for name, want := range k.idx {
		got, err := readShaperMarker(filepath.Join(dir, "run", "tc_shaper_active_"+name))
		if err != nil || got != want {
			t.Fatalf("重连后 %s 凭据 %d，期望 %d，错误 %v", name, got, want, err)
		}
	}
}
