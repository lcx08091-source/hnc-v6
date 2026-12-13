package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestR2UnblockChecksFilter(t *testing.T) {
	dir := hnc01Env(t)
	if !tryNativeBlacklistSetEx(dir, hnc01MAC, true).OK {
		t.Fatal("setup")
	}
	nativePipeRestoreExecFn = func(_ string, _ []string, p []byte, _ time.Duration) error {
		if strings.Contains(string(p), "*filter") {
			return errors.New("fixture: filter unavailable")
		}
		return nil
	}
	_, r := hnc01PostAction(t, newServer(dir), "bl_del", map[string]string{"mac": hnc01MAC})
	t.Logf("response=%+v, storedBlocked=%v", r, rulesStore.IsBlacklisted(dir, hnc01MAC))
	if r.OK {
		t.Error("unblock reported success when filter submission failed and readback unavailable")
	}
}
func TestR2NoStaleBlockAfterUnblock(t *testing.T) {
	dir := hnc01Env(t)
	ipv6StackStateFn = func() string { return fwStackEnabled }
	ifaceHasIPv6AddrFn = func(string) (bool, bool) { return true, true }
	queued := make(chan struct{})
	resume := make(chan struct{})
	var once sync.Once
	fwCompensateDelayFn = func(int) time.Duration { once.Do(func() { close(queued) }); <-resume; return 0 }
	var second atomic.Bool
	writes := make(chan bool, 24)
	nativePipeRestoreExecFn = func(bin string, _ []string, p []byte, _ time.Duration) error {
		if strings.Contains(bin, "ip6tables") && !second.Load() {
			return errors.New("fixture: v6 failure")
		}
		if strings.Contains(bin, "/iptables-restore") {
			writes <- strings.Contains(strings.ToLower(string(p)), "--mac-source "+hnc01MAC+" -j drop")
		}
		return nil
	}
	script := hnc08Script(t, dir, 0)
	srv := newServer(dir)
	params := map[string]string{"mac": hnc01MAC}
	_, b := hnc01PostAction(t, srv, "bl_add", params)
	t.Logf("add=%+v, fallback=%q", b, hnc08ScriptCalls(script))
	select {
	case <-queued:
	case <-time.After(2 * time.Second):
		close(resume)
		t.Fatal("delayed compensation not observed; recheck fixture if scheduling changed")
	}
	second.Store(true)
	_, u := hnc01PostAction(t, srv, "bl_del", params)
	t.Logf("del=%+v", u)
	close(resume)
	waitFirewallCompensationIdle()
	if !u.OK {
		t.Fatalf("unblock failed %+v", u)
	}
	var results []bool
	for len(writes) > 0 {
		results = append(results, <-writes)
	}
	stored := rulesStore.IsBlacklisted(dir, hnc01MAC)
	t.Logf("v4 submitted block flags=%v, storedBlocked=%v", results, stored)
	if len(results) == 0 || results[len(results)-1] || stored {
		t.Error("delayed task overwrote newer unblock")
	}
}
func TestR2LimitedForwardHook(t *testing.T) {
	v := parseFWBlockVerdict("-N HNC_CTRL\n-A FORWARD -p tcp -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source "+hnc01MAC+" -j DROP\n", hnc01MAC)
	if v.Effective() {
		t.Errorf("protocol-specific jump treated as full coverage: %+v", v)
	}
}
func TestR2RootNoIFB(t *testing.T) {
	dir := hnc07Env(t, true, "100mbit", "50mbit")
	s := newServer(dir)
	k := newHNC07Kernel()
	delete(k.idx, "ifb0")
	hnc07Install(t, k)
	arb := s.shaperArbiter()
	hnc07HookArbiter(arb, k, nil)
	fin := finalizeDataplaneRestore(s, dir, hnc07Iface, hnc07Down)
	t.Logf("up requested=%d, result=%+v", arb.Snapshot().EffectiveUpKbps, fin)
	if arb.Snapshot().EffectiveUpKbps <= 0 {
		t.Fatal("setup no up")
	}
	if fin.RootVerified {
		t.Error("uplink never checked but root is verified")
	}
}
func TestR2ClearWithResidualQueue(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	k.delErr[hnc08Up] = errors.New("rtnl kernel errno 5: input/output error")
	script := hnc08Script(t, dir, 0)
	r := actionRuleClear(dir, map[string]string{"mac": hnc08MAC})
	rate, still := k.rate(hnc08Up, minor)
	t.Logf("response=%+v, old queue=%t rate=%d, shell=%q", r, still, rate, hnc08ScriptCalls(script))
	if r.OK && still && rate == hnc08Bps(t, "2") {
		t.Error("shell returned zero but old uplink remains")
	}
}
func TestR2PersistedPartialIsNotSuccess(t *testing.T) {
	f := newFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000}
	f.writeRules()
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "block"}); !r.OK {
		t.Fatal(r)
	}
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	f.tickExpect(at(29, 10, 0), 0, "baseline")
	f.writeDevices(map[string][2]int64{tMAC: {int64(bytesPerGB) * 11 / 10, 0}})
	attempts := 0
	f.c.apply = func(mac string, from, to limitRule) applyResult {
		attempts++
		f.rules[mac] = to
		f.writeRules()
		return applyResult{Status: actionStatusPartial, Err: errors.New("fixture: saved but not fully applied")}
	}
	f.c.tick(at(29, 10, 1))
	_, q := hnc04View(t, f.c, tMAC)
	t.Logf("first attempts=%d quota=%+v", attempts, q)
	if attempts != 1 || q["applied"] == true {
		t.Fatal("initial failure expected")
	}
	f.c.tick(at(29, 10, 2))
	_, q = hnc04View(t, f.c, tMAC)
	t.Logf("second attempts=%d quota=%+v", attempts, q)
	if q["applied"] == true {
		t.Error("quota became applied without successful apply or readback")
	}
}

func TestR2SideEffectFailure(t *testing.T) {
	dir := t.TempDir()
	orig := nativeBPFDirPath
	nativeBPFDirPath = dir
	hub := defaultGlobalHub.Swap(nil)
	t.Cleanup(func() { nativeBPFDirPath = orig; defaultGlobalHub.Store(hub) })
	if err := os.Mkdir(filepath.Join(dir, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bin", "hnc_clsact_sync.sh"), []byte("#!/bin/sh\nexit 7\n"), 0755); err != nil {
		t.Fatal(err)
	}
	before := laneSideEffects.health()
	sh := laneShellExec.health()
	syncNativeDataplaneSideEffects(dir, "")
	after := laneSideEffects.health()
	shell := laneShellExec.health()
	t.Logf("shell failures +%d (%s), side effects completed +%d, failed +%d", shell.Failed-sh.Failed, shell.LastError, after.Completed-before.Completed, after.Failed-before.Failed)
	if shell.Failed == sh.Failed {
		t.Fatal("fixture: missing shell execution")
	}
	if after.Completed != before.Completed || after.Failed != before.Failed+1 || after.LastResult != "failed" {
		t.Error("failed synchronous effect counted as success")
	}
	// 车道统计为进程级。先验证本次故障的快照，再验证同一路径恢复，
	// 防止注入的 rc=7 残留在其他实例的首次健康检查中。
	s := newServer(dir)
	h := NewCoreHub(s)
	defer h.Close()
	if snap := h.RefreshSnapshotNow(); snap == nil || snap.Healthy || snap.WorkLanes["dataplane_side_effects"].LastResult != "failed" {
		t.Fatal("missing failure in health report")
	}
	if err := os.WriteFile(filepath.Join(dir, "bin", "hnc_clsact_sync.sh"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	syncNativeDataplaneSideEffects(dir, "")
	healed := h.RefreshSnapshotNow().WorkLanes["dataplane_side_effects"]
	if healed.Completed != after.Completed+1 || healed.Failed != after.Failed || healed.LastResult != "ok" || healed.InFlight != 0 {
		t.Fatalf("health did not recover: %+v", healed)
	}
}

func TestR2UnblockFailedAndShellUnconfirmed(t *testing.T) {
	dir := hnc01Env(t)
	if err := rulesStore.SetBlacklist(dir, hnc01MAC, true); err != nil {
		t.Fatal(err)
	}
	hnc08Script(t, dir, 0)
	nativePipeRestoreExecFn = func(string, []string, []byte, time.Duration) error { return errors.New("native failure") }
	r := actionBLDel(dir, map[string]string{"mac": hnc01MAC})
	if r.OK || r.Status != actionStatusPartial {
		t.Fatalf("unproven fallback: %+v", r)
	}
}

func TestR2CompensationRespectsIntentAndDirectory(t *testing.T) {
	dir := hnc01Env(t)
	other := t.TempDir()
	var writes atomic.Int32
	nativePipeRestoreExecFn = func(string, []string, []byte, time.Duration) error { writes.Add(1); return nil }
	if err := rulesStore.SetBlacklist(dir, hnc01MAC, true); err != nil {
		t.Fatal(err)
	}
	scheduleFirewallCompensation(dir, hnc01MAC, false)
	waitFirewallCompensationIdle()
	if writes.Load() != 0 {
		t.Fatal("disk intent was ignored")
	}
	cancelFirewallCompensation(other, hnc01MAC)
	scheduleFirewallCompensation(dir, hnc01MAC, true)
	cancelFirewallCompensation(other, hnc01MAC)
	waitFirewallCompensationIdle()
	if writes.Load() == 0 {
		t.Fatal("other instance canceled active repair")
	}
}

func TestR2RestrictedMultiHop(t *testing.T) {
	dump := "-N HNC_CTRL\n-A FORWARD -j LINK\n-A LINK -p tcp -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source " + hnc01MAC + " -j DROP\n"
	if v := parseFWBlockVerdict(dump, hnc01MAC); v.Effective() || !v.PartialBlock {
		t.Fatal(v)
	}
	if v := parseFWBlockVerdict(dump+"-A FORWARD -j HNC_CTRL\n", hnc01MAC); !v.Effective() {
		t.Fatal(v)
	}
}

func TestR2RestartRetriesFailedDirectionOnce(t *testing.T) {
	f := newFixture(t)
	f.rules[tMAC] = limitRule{DownKbit: 10000}
	f.writeRules()
	f.writeDevices(map[string][2]int64{tMAC: {0, 0}})
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"22:00","end":"07:00","down_mbps":2}]`}); !r.OK {
		t.Fatal(r)
	}
	f.c.apply = func(mac string, from, to limitRule) applyResult {
		f.rules[mac] = to
		f.writeRules()
		return applyResult{Status: actionStatusPartial, Err: errors.New("tc partial")}
	}
	f.c.tick(at(28, 22, 0))
	f.newCtl()
	old := limitActRuleSet
	t.Cleanup(func() { limitActRuleSet = old })
	calls := 0
	limitActRuleSet = func(_ string, p map[string]string) actionResp {
		calls++
		if p["mac"] != tMAC || p["rate_down"] != "2000kbit" {
			t.Fatalf("retry params: %v", p)
		}
		return actionResp{OK: true, Status: actionStatusVerified}
	}
	f.c.apply = f.c.applyViaActions
	f.c.tick(at(28, 22, 1))
	f.c.tick(at(28, 22, 2))
	eff, _ := hnc04View(t, f.c, tMAC)
	if calls != 1 || eff["verified"] != true || f.c.st.Devices[tMAC].Base.DownKbit != 10000 {
		t.Fatalf("calls=%d eff=%v", calls, eff)
	}
}
func TestR2WorkLaneLatestResult(t *testing.T) {
	l := &workLane{}
	l.enabled.Store(true)
	l.begin()(errors.New("failed"))
	if h := l.health(); h.LastResult != "failed" || h.Failed != 1 {
		t.Fatal(h)
	}
	l.begin()(nil)
	if h := l.health(); h.LastResult != "ok" || h.Completed != 1 || h.Failed != 1 {
		t.Fatal(h)
	}
}
func TestR2RootZeroDetectsResidual(t *testing.T) {
	k := newHNC07Kernel()
	hnc07Install(t, k)
	k.put(hnc07Up, 1, kbpsToBytesPerSec(2000))
	if err, _ := verifyRootShaperReadback(hnc07Iface, hnc07Down, ArbiterSnapshot{}); err == nil {
		t.Fatal("stale root")
	}
}
func TestR2ClearQueueOwnership(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(map[bool]string{false: "exclusive", true: "shared"}[shared], func(t *testing.T) {
			k, dir, minor := hnc08Env(t)
			if shared {
				if err := rulesStore.SetDeviceField(dir, hnc08MAC, "delay_ms", 1); err != nil {
					t.Fatal(err)
				}
				if err := rulesStore.SetDeviceField(dir, hnc08MAC, "delay_enabled", true); err != nil {
					t.Fatal(err)
				}
			}
			r := actionRuleClear(dir, map[string]string{"mac": hnc08MAC})
			if !r.OK || r.Steps["down"] != actionStepVerified || r.Steps["up"] != actionStepVerified {
				t.Fatal(r)
			}
			for _, idx := range []int{hnc08Up, hnc08Down} {
				rate, exists := k.rate(idx, minor)
				if exists != shared || shared && rate != DefaultHTBRootRateBps {
					t.Fatalf("idx=%d rate=%d exists=%v", idx, rate, exists)
				}
			}
		})
	}
}
func TestR2PoliceMatchesOnlyOwner(t *testing.T) {
	s := "filter parent ffff: protocol all pref 305 u32 police"
	if !devicePolicePresent(s, 5) || devicePolicePresent(s, 6) || devicePolicePresent("filter pref 305 fw", 5) {
		t.Fatal("police attribution")
	}
}
func TestR2ChangedIFBStopsCompensation(t *testing.T) {
	k, dir, minor := hnc08Env(t)
	prev := limitPrevKernel{Iface: hnc08Iface, Ifidx: hnc08Down, IfbIdx: hnc08Up, UpKnown: true, UpMode: limitUpModeIFB, Minor: minor}
	k.idx["ifb0"] = hnc08NewIf
	r := limitNativeResult{UpTouched: true}
	limitCompensate(dir, prev, &r, false)
	if !r.PendingRepair || len(k.upserts) != 0 || len(k.deletes) != 0 {
		t.Fatal(r)
	}
}
