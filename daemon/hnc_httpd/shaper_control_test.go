package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 联动静态规则读写、仲裁与内核读回，只有接口与内核命令用内存表替代。
func shaperFixture(t *testing.T, ifb bool) (*server, *hnc07Kernel) {
	t.Helper()
	k := newHNC07Kernel()
	dir := hnc07Env(t, true, "11mbit", "0")
	if !ifb {
		delete(k.idx, "ifb0")
		writeFileT(t, filepath.Join(dir, "run", "capabilities.json"), `{"ifb_supported":false,"uplink_supported":false,"uplink_police_supported":true}`)
	}
	writeStub(t, dir, "json_set.sh", "exit 0\n")
	k.put(hnc07Down, 1, kbpsToBytesPerSec(11000))
	hnc07Install(t, k)
	s := &server{hncDir: dir}
	t.Cleanup(func() { rootShaperArbiterRegistry.Delete(s) })
	hnc07HookArbiter(s.shaperArbiter(), k, nil)
	return s, k
}

func TestShaperDropUploadPreservesTargetAndCanRecover(t *testing.T) {
	s, k := shaperFixture(t, false)
	r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "20mbit", "rate_up": "5mbit"})
	if !r.OK || r.Status != actionStatusPartial || r.Steps["up"] != actionStepUnsupported || r.Steps["down"] != actionStepVerified {
		t.Fatalf("需要分方向结果：%+v", r)
	}
	if k.rate(hnc07Down, 1) != kbpsToBytesPerSec(20000) || s.shaperArbiter().appliedUpKbps != 0 {
		t.Fatal("下行未执行或上传误报")
	}
	if d, u := readStaticShaperDiskBps(s.hncDir); d != 2500000 || u != 625000 {
		t.Fatalf("丢失静态目标 %d/%d", d, u)
	}
	a := s.shaperArbiter()
	if d, u := a.EffectiveRateKbps(); d != 20000 || u != 0 || computeUpBgCeilKbpsForServer(s, s.hncDir, 80) != 0 {
		t.Errorf("上行尚未执行，护航却拿到 %d/%d kbit/s", d, u)
	}
	if snap := a.Snapshot(); snap.StaticUpMbps != 5 || snap.EffectiveUpMbps != 0 || !strings.Contains(snap.ActiveLimiterReason, "上行") {
		t.Errorf("实时状态未区分待恢复的上行目标 %+v", snap)
	}
	k.idx["ifb0"] = hnc07Up
	writeFileT(t, filepath.Join(s.hncDir, "run", "capabilities.json"), `{"ifb_supported":true,"uplink_supported":true}`)
	if _, err := s.shaperArbiter().ReplayAfterRestoreErr(time.Now(), hnc07Iface); err != nil || k.rate(hnc07Up, 1) != 625000 {
		t.Fatalf("恢复上传失败 %v", err)
	}
	if d, u := a.EffectiveRateKbps(); d != 20000 || u != 5000 || computeUpBgCeilKbpsForServer(s, s.hncDir, 80) != 4000 {
		t.Errorf("护航未恢复已下发的上行预算 %d/%d", d, u)
	}
}

func TestShaperRejectsUnsupportedUploadBeforeChangingDownload(t *testing.T) {
	s, k := shaperFixture(t, false)
	n := k.writeCount()
	r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "0", "rate_up": "5mbit"})
	if r.OK || r.Status != actionStatusUnsupported || k.writeCount() != n {
		t.Fatalf("仅上行不支持不得修改旧规则 %+v", r)
	}
	if d, u := readStaticShaperDiskBps(s.hncDir); d != 1375000 || u != 0 {
		t.Fatalf("原规则被改 %d/%d", d, u)
	}
}

func TestShaperPreservesKbitPrecisionAndRejectsZero(t *testing.T) {
	s, k := shaperFixture(t, true)
	r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "99kbit", "rate_up": "128kbit"})
	if !r.OK || k.rate(hnc07Down, 1) != 12375 || k.rate(hnc07Up, 1) != 16000 {
		t.Fatalf("精度丢失 %+v，%d/%d", r, k.rate(hnc07Down, 1), k.rate(hnc07Up, 1))
	}
	n := k.writeCount()
	r = actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "0mbit", "rate_up": "0kbit"})
	if r.OK || k.writeCount() != n {
		t.Fatalf("双零输入被当作启用 %+v", r)
	}
}

func TestShaperFailureRestoresOnlyItsOwnFields(t *testing.T) {
	for _, mode := range []string{"error", "ignored", "rollback_denied"} {
		t.Run(mode, func(t *testing.T) {
			s, k := shaperFixture(t, true)
			a := s.shaperArbiter()
			attempt := 0
			a.applyHook = func(iface string, active bool, down, up int, prev bool) error {
				attempt++
				if attempt == 1 {
					// 另一写者在执行过程中更新了无关配置，回滚不能覆盖。
					if err := rulesStore.Mutate(s.hncDir, func(m map[string]any) error { m["webui_port"] = 8201; return nil }); err != nil {
						t.Fatal(err)
					}
					if mode == "ignored" {
						return nil
					}
					k.put(hnc07Down, 1, kbpsToBytesPerSec(down))
					return errors.New("upload denied")
				}
				if mode == "rollback_denied" {
					return errors.New("restore denied")
				}
				k.put(hnc07Down, 1, kbpsToBytesPerSec(down))
				return nil
			}
			r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "20mbit", "rate_up": "5mbit"})
			if r.OK {
				t.Fatalf("内核不符仍报成功 %+v", r)
			}
			if mode == "rollback_denied" {
				if r.Status != actionStatusPartial || r.Steps["rollback"] != actionStepFailed {
					t.Fatalf("回滚失败必须可见 %+v", r)
				}
			} else if k.rate(hnc07Down, 1) != 1375000 || r.Steps["rollback"] != actionStepVerified {
				t.Fatalf("未恢复原限速 %+v", r)
			}
			if d, u := readStaticShaperDiskBps(s.hncDir); d != 1375000 || u != 0 {
				t.Fatalf("配置没有回滚 %d/%d", d, u)
			}
			if v, err := rulesStore.ReadAll(s.hncDir); anyToRuleInt(v["webui_port"]) != 8201 || err != nil {
				t.Fatalf("并发配置丢失 %v %v", v, err)
			}
		})
	}
}

func TestShaperExplicitOffCannotTouchStaleIface(t *testing.T) {
	s, k := shaperFixture(t, true)
	if err := os.WriteFile(filepath.Join(s.hncDir, "run", "hnc_state"), []byte("OFF\n"), 0600); err != nil {
		t.Fatal(err)
	}
	writeStub(t, s.hncDir, "device_detect.sh", "echo wlan0\n")
	n := k.writeCount()
	r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "20mbit"})
	if r.OK || n != k.writeCount() {
		t.Fatalf("热点已关仍改动接口 %+v", r)
	}
}

func TestShaperCanRecoverWithoutOpeningUI(t *testing.T) {
	s, k := shaperFixture(t, false)
	r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "12mbit", "rate_up": "96kbit"})
	if r.Status != actionStatusPartial {
		t.Fatal(r)
	}
	now := time.Unix(8000, 0)
	n := k.writeCount()
	for i := 0; i < 60; i++ {
		s.retryDeferredRoot(now.Add(time.Duration(i) * time.Second))
	}
	if n != k.writeCount() {
		t.Fatal("能力未变时不应重复改写下行")
	}
	k.idx["ifb0"] = hnc07Up
	writeFileT(t, filepath.Join(s.hncDir, "run", "capabilities.json"), `{"uplink_supported":true,"ifb_supported":true}`)
	s.retryDeferredRoot(now.Add(time.Minute))
	if k.rate(hnc07Up, 1) != 12000 {
		t.Fatal("能力恢复但未补齐上传")
	}
	n = k.writeCount()
	s.retryDeferredRoot(now.Add(2 * time.Minute))
	if n != k.writeCount() {
		t.Fatal("完整后仍然反复下发")
	}
}

func TestShaperActorBackendAndOwnership(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	a := NewDataplaneActor()
	owned, redirect, errNL, hasRT, hasCls, pinned := true, true, true, true, true, true
	var batches, native int
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(n string) (int, error) {
			if n == "wlan2" {
				return 11, nil
			}
			if n == "ifb0" {
				return 12, nil
			}
			return 0, errors.New("missing")
		}
		h.probeKernel = func(int) (bool, bool, bool) { return hasRT, hasCls, true }
		h.clsactPinnedReady = func(string, string) bool { return pinned }
		h.edtReady = func(string, string) bool { return true }
		h.offloadValidUntil = func(string, string) time.Time { return time.Now().Add(offloadSampleTTL) }
		h.ownedRoot = func(string, string, int) bool { return owned }
		h.ifbPathReady = func(int, int) bool { return redirect }
		h.openSocket = func() (int, error) { return 12, nil }
		h.closeSocket = func(int) {}
		h.tuneShaperOnSock = func(_ globalShaperProfile, _ int, _ int, _ uint64, _ int, _ uint64) (int, error) {
			native++
			if errNL {
				return 0, errors.New("netlink unavailable")
			}
			return 2, nil
		}
		h.resolveBin = func(bin string) string { return "/mock/" + bin }
		h.runTier3Cmd = func(string, []string, []byte) error { batches++; return nil }
	})
	defer a.Close()
	probe := func() string { return probeDataplaneTierOnActor(a, dir, "wlan2") }
	if probe() != DataplaneTierEDT {
		t.Fatal("完整能力探测失败")
	}
	if err := tuneGlobalShaperOnActor(a, dir, 20000, 5000); err != nil || a.Status().ShaperBackend != "tc_batch" || batches != 1 {
		t.Fatalf("回退未记录 %v %+v", err, a.Status())
	}
	hasRT = false
	if probe() != DataplaneTierAtomicBatch {
		t.Fatal("未降级")
	}
	errNL, hasRT, hasCls = false, true, false
	if probe() != DataplaneTierNativeNetlink {
		t.Fatal("只有标记、无 clsact，不能认定可用")
	}
	if err := tuneGlobalShaperOnActor(a, dir, 20000, 5000); err != nil || a.Status().ShaperBackend != "netlink_htb" || batches != 1 {
		t.Fatalf("恢复能力后同值被误去重 %+v", a.Status())
	}
	hasCls, pinned = true, false
	if probe() != DataplaneTierNativeNetlink {
		t.Fatal("仅 clsact 不足以证明模块可用")
	}
	count := native
	owned = false
	if err := tuneGlobalShaperOnActor(a, dir, 22000, 5000); err == nil {
		t.Fatal("写入了外部 HTB")
	}
	if err := resetGlobalShaperOnActor(a, dir); err == nil {
		t.Fatal("复位了外部 HTB")
	}
	owned, redirect = true, false
	if err := tuneGlobalShaperOnActor(a, dir, 20001, 5000); err == nil {
		t.Fatal("无上行重定向却报告双向执行")
	}
	if native != count || batches != 1 {
		t.Fatal("未通过归属/路径检查不应发出写命令")
	}
}

func TestShaperCompatMissingScript(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	writeFileT(t, filepath.Join(dir, "run", "native_dp.disabled"), "1")
	for _, on := range []bool{false, true} {
		if err := executeRootShaperDataplane(dir, "wlan2", on, 20000, 5000, true, true); err == nil {
			t.Fatalf("缺失执行器不能报告成功 %v", on)
		}
	}
}

func TestTierUntrustedHints(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	for _, v := range []string{"inactive", "attached=0", "not_attached", "unavailable"} {
		writeFileT(t, filepath.Join(dir, "run", "clsact.state"), v)
		if defaultCheckClsactPinnedReady(dir, "wlan2") {
			t.Errorf("错误状态被认作有效 %q", v)
		}
	}
	writeFileT(t, filepath.Join(dir, "run", "offload_guard.json"), `{"mode":"on","iface":"ap1","fallback_active":true}`)
	if defaultCheckOffloadControlled(dir, "wlan2") {
		t.Fatal("不可复用其他网卡的检测结果")
	}
}

func shaperLiveFixture(t *testing.T) (*server, *hnc07Kernel) {
	t.Helper()
	s, k := shaperFixture(t, true)
	dir := s.hncDir
	s.jsonCache = newJSONFileCache()
	s.limitCtl = newLimitCtl(dir, &s.actionMu)
	t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "nf_conntrack"))
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "nf_conntrack_acct"))
	t.Setenv("HNC_PROC_NET_DIR", filepath.Join(dir, "proc"))
	writeFileT(t, filepath.Join(dir, "run", "neigh_fallback.disabled"), "1")
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), "{}")
	return s, k
}

func TestShaperLiveReasonKeepsKbitPrecision(t *testing.T) {
	for _, tc := range []struct {
		down, up, text string
		kbps           float64
	}{
		{"64kbit", "0", "0.064 Mbps", 64},
		{"64kbit", "128kbit", "下行上限 0.064 Mbps，上行上限 0.128 Mbps", 64},
		{"0", "128kbit", "0.128 Mbps", 128},
		{"13001kbit", "0", "13.001 Mbps", 13001},
		{"10mbit", "0", "10 Mbps", 10000},
	} {
		t.Run(tc.text, func(t *testing.T) {
			s, k := shaperLiveFixture(t)
			key := "effective_down_kbps"
			if tc.down == "0" {
				k.put(hnc07Down, 1, DefaultHTBRootRateBps)
				key = "effective_up_kbps"
			}
			r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": tc.down, "rate_up": tc.up})
			if !r.OK || r.Status != actionStatusVerified {
				t.Fatal(r)
			}
			for i, live := range liveReadingsRC2(t, s) {
				reason, _ := live["active_limiter_reason"].(string)
				if live[key] != tc.kbps || !strings.Contains(reason, tc.text) {
					t.Errorf("来源 %d 速率 %v kbit/s，说明 %q，期望 %s", i, live[key], reason, tc.text)
				}
			}
		})
	}
}

func TestShaperCleanupKeepsSettingsUntilManualReapply(t *testing.T) {
	s, k := shaperLiveFixture(t)
	dir := s.hncDir
	writeStub(t, dir, "cleanup.sh", "date +%s > \"$HNC_DIR/run/cleanup_rules.marker\"\necho HNC_CLEANUP=verified\n")
	check := func(down, up int) {
		t.Helper()
		if d, u := s.shaperArbiter().EffectiveRateKbps(); d != down || u != up {
			t.Errorf("护航预算 %d/%d，期望 %d/%d", d, u, down, up)
		}
		want := actionStatusVerified
		if down == 0 {
			want = "withdrawn"
		}
		for i, live := range liveReadingsRC2(t, s) {
			if live["effective_down_kbps"] != float64(down) || live["effective_up_kbps"] != float64(up) {
				t.Errorf("实时来源 %d 读回 %v/%v，期望 %d/%d", i, live["effective_down_kbps"], live["effective_up_kbps"], down, up)
			}
			if live["shaper_status"] != want {
				t.Errorf("实时来源 %d 整形状态 %v，期望 %q", i, live["shaper_status"], want)
			}
			reason, _ := live["active_limiter_reason"].(string)
			sources, _ := live["throttle_sources"].([]any)
			if live["hotspot_active"] != true || (len(sources) > 0) != (down > 0) || strings.Contains(reason, "12 Mbps") != (down > 0) {
				t.Errorf("实时来源 %d 状态 %q %v", i, reason, sources)
			}
		}
	}
	params := map[string]string{"enabled": "true", "rate_down": "12mbit", "rate_up": "2mbit"}
	if r := actionGlobalShaperSet(s, params); r.Status != actionStatusVerified {
		t.Fatal(r)
	}
	check(12000, 2000)
	if r := actionCleanupRules(dir); r.Status != actionStatusVerified || !cleanupRulesSuppressed(dir) {
		t.Fatal(r)
	}
	k.rates = make(map[int]map[uint16]uint64)
	check(0, 0)
	if d, u := readStaticShaperDiskBps(dir); d != 1500000 || u != 250000 {
		t.Fatalf("临时撤销修改了配置 %d/%d", d, u)
	}
	restarted := &server{hncDir: dir}
	t.Cleanup(func() { rootShaperArbiterRegistry.Delete(restarted) })
	if d, u := restarted.shaperArbiter().EffectiveRateKbps(); d != 0 || u != 0 {
		t.Errorf("抑制期重启后误用保留的配置 %d/%d", d, u)
	}
	if r := actionGlobalShaperSet(s, params); r.Status != actionStatusVerified {
		t.Fatal(r)
	}
	check(12000, 2000)
}

func TestShaperDisplaysAppliedRatesInsideDeadband(t *testing.T) {
	s, k := shaperFixture(t, true)
	a := s.shaperArbiter()
	for _, target := range []float64{8, 8.1} {
		if _, err := a.UpdateAutorate(time.Now(), hnc07Iface, true, target, 3, false); err != nil {
			t.Fatal(err)
		}
	}
	if d, u := a.EffectiveRateKbps(); d != 8000 || u != 3000 || k.rate(hnc07Down, 1) != 1000000 || a.Snapshot().AutorateRawDownMbps != 8.1 {
		t.Errorf("阈值内应保留上次执行速率，得到 %d/%d", d, u)
	}
}

func TestShaperLiveOnlyCountsConfirmedDirections(t *testing.T) {
	s, k := shaperFixture(t, true)
	a := s.shaperArbiter()
	if snap := a.liveSnapshot(); snap.StaticDownMbps != 11 || snap.EffectiveDownMbps != 0 || snap.ActiveLimiterReason != "" {
		t.Fatalf("启动配置不代表已执行 %+v", snap)
	}
	for _, tc := range []struct {
		idx, down, up int
		pending       string
	}{{hnc07Up, 20000, 0, "上行待核验"}, {hnc07Down, 0, 5000, "下行待核验"}} {
		k.dumpErr[tc.idx] = errors.New("暂时无法读取")
		r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "20mbit", "rate_up": "5mbit"})
		snap := a.liveSnapshot()
		d, u := a.EffectiveRateKbps()
		if r.Status != actionStatusApplied || snap.ShaperStatus != actionStatusPartial || snap.EffectiveDownKbps != tc.down || snap.EffectiveUpKbps != tc.up ||
			d != tc.down || u != tc.up || !strings.Contains(snap.ActiveLimiterReason, tc.pending) {
			t.Errorf("期望 %s，动作 %s，实时 %d/%d %q，护航 %d/%d", tc.pending, r.Status, snap.EffectiveDownKbps, snap.EffectiveUpKbps, snap.ActiveLimiterReason, d, u)
		}
		delete(k.dumpErr, tc.idx)
		if res := finalizeDataplaneRestore(s, s.hncDir, hnc07Iface, hnc07Down); !res.RootVerified {
			t.Fatal(res)
		}
		if snap := a.liveSnapshot(); snap.EffectiveDownKbps != 20000 || snap.EffectiveUpKbps != 5000 || snap.ShaperStatus != actionStatusVerified {
			t.Errorf("读回恢复后仍未更新 %+v", snap)
		}
	}
}

func TestShaperReadbackBoundToPortIdentity(t *testing.T) {
	for _, name := range []string{hnc07Iface, "ifb0"} {
		t.Run(name, func(t *testing.T) {
			s, k := shaperFixture(t, true)
			a := s.shaperArbiter()
			r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "20mbit", "rate_up": "5mbit"})
			if snap := a.liveSnapshot(); snap.ShaperStatus != actionStatusVerified || snap.EffectiveDownKbps != 20000 || snap.EffectiveUpKbps != 5000 {
				t.Fatalf("初次读回 %+v %+v", r, snap)
			}
			k.mu.Lock()
			original := k.idx[name]
			k.idx[name] = original + 9
			k.mu.Unlock()
			snap := a.liveSnapshot()
			d, u := a.EffectiveRateKbps()
			wantDown := 0
			if name == "ifb0" {
				wantDown = 20000 // 单独换 IFB 不影响已核验的下行
			}
			if snap.ShaperStatus != actionStatusPartial || snap.EffectiveDownKbps != wantDown || d != wantDown || snap.EffectiveUpKbps != 0 || u != 0 || !strings.Contains(snap.ActiveLimiterReason, "待核验") {
				t.Fatalf("%s 索引变化后仍确认旧回执，实时 %d/%d，调度 %d/%d，状态 %s", name, snap.EffectiveDownKbps, snap.EffectiveUpKbps, d, u, snap.ShaperStatus)
			}
		})
	}
}

func TestShaperIncompleteRollbackInvalidatesPreviousReceipt(t *testing.T) {
	s, k := shaperFixture(t, true)
	a := s.shaperArbiter()
	original := map[string]string{"enabled": "true", "rate_down": "11mbit", "rate_up": "3mbit"}
	check := func() {
		t.Helper()
		r := actionGlobalShaperSet(s, original)
		snap := a.liveSnapshot()
		if !r.OK || snap.ShaperStatus != actionStatusVerified || snap.EffectiveDownKbps != 11000 || snap.EffectiveUpKbps != 3000 {
			t.Fatalf("原配置未通过读回 %+v", r)
		}
	}
	check()
	apply := a.applyHook
	a.applyHook = func(_ string, _ bool, down, _ int, _ bool) error {
		k.put(hnc07Down, 1, kbpsToBytesPerSec(down))
		return errHTBIncompleteRollback
	}
	r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "20mbit", "rate_up": "5mbit"})
	if r.OK || r.Status != actionStatusPartial || k.rate(hnc07Down, 1) != 20000*125 {
		t.Fatal("回滚失败时不应重写队列", r)
	}
	snap := a.liveSnapshot()
	d, u := a.EffectiveRateKbps()
	if snap.ShaperStatus != actionStatusPartial || snap.EffectiveDownKbps != 0 || snap.EffectiveUpKbps != 0 || d != 0 || u != 0 {
		t.Errorf("整组回滚未核实时仍沿用先前的回执，实时 %d/%d %q，护航 %d/%d", snap.EffectiveDownKbps, snap.EffectiveUpKbps, snap.ShaperStatus, d, u)
	}
	a.applyHook = apply
	check()
}

func TestShaperBackupReadbackOnlyInvalidatesCurrentReceipt(t *testing.T) {
	for _, mode := range []string{"matched", "mismatch", "superseded"} {
		t.Run(mode, func(t *testing.T) {
			s, k := shaperFixture(t, true)
			a := s.shaperArbiter()
			apply := a.applyHook
			a.applyHook = nil
			writeFileT(t, filepath.Join(s.hncDir, "run", "native_dp.disabled"), "1")
			writeStub(t, s.hncDir, "tc_manager.sh", "echo GLOBAL_SHAPER=on down=11mbit up=0\n")
			want := 11000
			if mode != "matched" {
				k.put(hnc07Down, 1, 24000*125)
				want = 0
			}
			if mode == "superseded" {
				// 旧队列的快照迟到，期间新目标已提交并核验。
				nlDumpClassesForRuleFn = func(idx int) (map[string]HTBClassStat, error) {
					old, err := k.dump(idx)
					nlDumpClassesForRuleFn = k.dump
					a.applyHook = apply
					r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "8mbit"})
					if r.Status != actionStatusVerified {
						t.Fatal(r)
					}
					return old, err
				}
				want = 8000
			}
			err := s.replayBackupRoot(hnc07Iface, nil)
			snap := a.liveSnapshot()
			down, _ := a.EffectiveRateKbps()
			if (err == nil) != (mode == "matched") || (snap.ShaperStatus == actionStatusVerified) != (want > 0) ||
				mode == "mismatch" && snap.ShaperStatus != actionStatusPartial ||
				snap.EffectiveDownKbps != want || down != want {
				t.Errorf("备份读回 %v，实时 %d %q，护航 %d，期望 %d", err, snap.EffectiveDownKbps, snap.ShaperStatus, down, want)
			}
		})
	}
}
