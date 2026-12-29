package main

import (
	"errors"
	"os"
	"path/filepath"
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
	k.idx["ifb0"] = hnc07Up
	writeFileT(t, filepath.Join(s.hncDir, "run", "capabilities.json"), `{"ifb_supported":true,"uplink_supported":true}`)
	if _, err := s.shaperArbiter().ReplayAfterRestoreErr(time.Now(), hnc07Iface); err != nil || k.rate(hnc07Up, 1) != 625000 {
		t.Fatalf("恢复上传失败 %v", err)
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
