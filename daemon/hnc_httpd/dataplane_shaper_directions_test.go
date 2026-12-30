//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRC2ShaperOnlyChecksInvolvedDirections(t *testing.T) {
	for _, tt := range []struct {
		name           string
		ifb            bool
		down, up, skip string
	}{
		{"missing-ifb", false, "20mbit", "0", "up"},
		{"external-ifb", true, "20mbit", "0", "up"},
		{"external-ap", true, "0", "5mbit", "down"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, k := shaperFixture(t, tt.ifb)
			other := hnc07Up
			if tt.skip == "down" {
				other = hnc07Down
			}
			k.put(other, 1, kbpsToBytesPerSec(100000))
			withMockDPTierHooks(t, func(h *dpTierHooks) {
				h.ifaceIndex = k.resolve
				h.ownedRoot = func(_, _ string, idx int) bool { return idx > 0 && idx != other }
			})
			r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": tt.down, "rate_up": tt.up})
			if !r.OK || r.Status != actionStatusVerified || r.Steps[tt.skip] != actionStepSkipped || k.rate(other, 1) != kbpsToBytesPerSec(100000) {
				t.Errorf("未参与的方向不能标已验证或触发回滚 %+v", r)
			}
			fin := finalizeDataplaneRestore(s, s.hncDir, hnc07Iface, hnc07Down)
			if !fin.OK || fin.Status != actionStatusVerified || !fin.RootVerified || fin.RootErr != "" {
				t.Errorf("恢复后错误检查外部方向 %+v", fin)
			}
		})
	}
}

func TestRC2ShaperSameGenerationResetEvidence(t *testing.T) {
	s, k := shaperFixture(t, true)
	k.put(hnc07Up, 1, kbpsToBytesPerSec(100000))
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = k.resolve
		h.ownedRoot = func(_, _ string, idx int) bool { return idx == hnc07Down }
	})
	marker := filepath.Join(s.hncDir, "run", "tc_ifb_root_ifb0")
	check := func() {
		t.Helper()
		if err, na := verifyRootShaperReadbackInDir(s.hncDir, hnc07Iface, hnc07Down, ArbiterSnapshot{EffectiveDownKbps: 11000}); err != nil || na {
			t.Errorf("外部或旧代 IFB 不应被核验 %v %v", err, na)
		}
	}
	check()
	writeFileT(t, marker, fmt.Sprint(hnc07NewIdx))
	check()
	writeFileT(t, marker, fmt.Sprint(hnc07Up))
	if err, _ := verifyRootShaperReadbackInDir(s.hncDir, hnc07Iface, hnc07Down, ArbiterSnapshot{EffectiveDownKbps: 11000}); err == nil || !strings.Contains(err.Error(), "上行") {
		t.Fatal("同代复位证据不能跳过残留的上行限制", err)
	}
}

func TestRC2ShaperRejectsMidCommitReassignment(t *testing.T) {
	s, k := shaperFixture(t, true)
	a := s.shaperArbiter()
	attempts := 0
	a.applyHook = func(_ string, _ bool, down, _ int, _ bool) error {
		attempts++
		k.put(hnc07Down, 1, kbpsToBytesPerSec(down))
		k.idx["ifb0"] = hnc07NewIdx
		k.put(hnc07NewIdx, 1, kbpsToBytesPerSec(100000))
		return nil
	}
	r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "20mbit", "rate_up": "0"})
	if r.OK || r.Status != actionStatusPartial || attempts != 1 || k.rate(hnc07NewIdx, 1) != kbpsToBytesPerSec(100000) {
		t.Fatalf("代次更换后不应二次改树，提交 %d 次 %+v", attempts, r)
	}
}

func TestRC2ShaperRollbackReceipt(t *testing.T) {
	for _, tt := range []struct {
		name, line string
		attempts   int
	}{
		{"uncertain", "GLOBAL_SHAPER=rollback_failed", 1},
		{"ordinary", "GLOBAL_SHAPER=failed_restored", 2},
		{"prefix", "log: GLOBAL_SHAPER=rollback_failed", 2},
		{"suffix", "GLOBAL_SHAPER=rollback_failed_extra", 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := shaperFixture(t, true)
			s.shaperArbiter().applyHook = nil
			writeFileT(t, filepath.Join(s.hncDir, "run", "native_dp.disabled"), "1")
			count := filepath.Join(s.hncDir, "run", "attempts")
			writeStub(t, s.hncDir, "tc_manager.sh", fmt.Sprintf(`f='%s'
if [ ! -s "$f" ]; then
 echo first > "$f"
 echo "before"
 echo '%s'
 echo "after"
 exit 1
fi
echo again >> "$f"
exit 0
`, count, tt.line))
			r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "20mbit", "rate_up": "0"})
			b, e := os.ReadFile(count)
			if e != nil || r.OK || len(strings.Fields(string(b))) != tt.attempts {
				t.Fatalf("提交 %q %v，结果 %+v", b, e, r)
			}
			if tt.attempts == 1 && (r.Status != actionStatusPartial || r.Steps["rollback"] != actionStepFailed) {
				t.Fatalf("不确定时必须明确告知部分生效 %+v", r)
			}
			if tt.attempts == 2 && (r.Status != actionStatusFailed || r.Steps["rollback"] != actionStepVerified) {
				t.Fatalf("普通失败仍须复原旧树 %+v", r)
			}
			if d, u := readStaticShaperDiskBps(s.hncDir); d != 1375000 || u != 0 {
				t.Fatalf("未还原旧配置 %d/%d", d, u)
			}
		})
	}
}

func TestRC2ShaperAutorateRollback(t *testing.T) {
	for _, uncertain := range []bool{true, false} {
		t.Run(fmt.Sprint(uncertain), func(t *testing.T) {
			s, k := shaperFixture(t, true)
			ctl := newAutorateCtl(s.hncDir)
			ctl.bindServer(s)
			s.autorate = ctl
			a := s.shaperArbiter()
			attempts := 0
			a.applyHook = func(_ string, _ bool, down, up int, _ bool) error {
				attempts++
				if attempts == 1 {
					if uncertain {
						return errors.Join(errors.New("lost receipt"), errHTBIncompleteRollback)
					}
					return errors.New("regular error")
				}
				k.put(hnc07Down, 1, kbpsToBytesPerSec(down))
				if up > 0 {
					k.put(hnc07Up, 1, kbpsToBytesPerSec(up))
				}
				return nil
			}
			next := defaultAutorateConfig()
			next.Enabled = true
			r := ctl.ApplyConfig(next, hnc07Iface)
			if r.OK || ctl.Config().Enabled || a.autorateActive || a.autorateExplicit {
				t.Errorf("失败后仍持有新配置，%+v", r)
			}
			if uncertain && (attempts != 1 || r.Status != actionStatusPartial) {
				t.Fatalf("补偿不确定后仍写树 %d %+v", attempts, r)
			}
			if !uncertain && (attempts != 2 || r.Status != actionStatusFailed || r.Steps["rollback"] != actionStepVerified) {
				t.Fatalf("普通失败未正常补偿 %d %+v", attempts, r)
			}
		})
	}
}

func TestRC2ShaperManualRestoreKeepsCurrentRootWithExpress(t *testing.T) {
	dir := hnc07Env(t, true, "20mbit", "5mbit")
	s := &server{hncDir: dir}
	t.Cleanup(func() { rootShaperArbiterRegistry.Delete(s) })
	k := newHNC07Kernel()
	hnc07Install(t, k)
	hnc07FakeTCManager(t, dir, 0)
	writeStub(t, dir, "hnc_offload_guard.sh", repairGuardReceipt620(hnc07Down))
	writeFileT(t, filepath.Join(dir, "run", "vector_express_state.json"), `{"active":true,"bg_pool_ceil_pct":85}`)
	installExpressReadbacks(t, dir, expressReadback{20000, 5000, 20000, 5000, ""}, expressReadback{20000, 5000, 17000, 4250, "active"})
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = k.resolve
		h.openSocket = func() (int, error) { return 77, nil }
		h.closeSocket = func(int) {}
		h.tuneShaperOnSock = func(_ globalShaperProfile, _ int, d int, dr uint64, u int, ur uint64) (int, error) {
			k.put(d, 1, dr)
			k.put(u, 1, ur)
			// 模拟恢复同批次已经重新核验的后台细流记录，护航不得将它清空。
			actor := DefaultDataplaneActor()
			actor.leashSpec.active, actor.leashSpec.rateKbps = true, 1500
			actor.reconcileMap["leash:"+dir+":"+hnc07Iface] = "verified"
			return 2, nil
		}
		h.applyBatchOnSock = func(_ int, msgs [][]byte) (int, error) {
			for _, m := range msgs {
				if binary.LittleEndian.Uint16(m[4:6]) == rtnlNewTClass && binary.LittleEndian.Uint32(m[24:28]) == 0x18010 {
					idx := int(binary.LittleEndian.Uint32(m[20:24]))
					k.put(idx, v6ExpressClassMinor, k.rate(idx, 1))
				}
			}
			return len(msgs), nil
		}
	})
	t.Cleanup(func() {
		h := getDPTierHooks()
		_ = DefaultDataplaneActor().Do("end-test", func(a *DataplaneActor) error { a.resetSocket(h); a.publishSnapshotLocked(); return nil })
	})
	r := repairCurrentDataplane(s, "")
	st := CurrentDataplaneTierStatus()
	if !r.OK || r.Status != actionStatusVerified || !st.ExpressActive || k.rate(hnc07Down, v6ExpressClassMinor) == 0 {
		t.Fatalf("未完成护航重放 %+v %+v", r, st)
	}
	if st.GlobalDownKbps != 20000 || st.GlobalUpKbps != 5000 || st.ShaperBackend != "netlink_htb" || st.ShaperStatus != actionStatusApplied || st.ExpressUpBgCeilKbps != 4250 || st.UpdateLeashKbps != 1500 {
		t.Fatalf("护航重放清空了刚核验的总控或上行状态 %+v", st)
	}
}

func TestRC2ShaperStaticSwitchRestoresAutorateIntent(t *testing.T) {
	for _, phase := range []string{"commit", "generation", "ownership"} {
		t.Run(phase, func(t *testing.T) {
			s, k := shaperFixture(t, true)
			owns := true
			withMockDPTierHooks(t, func(h *dpTierHooks) {
				h.ifaceIndex = k.resolve
				h.ownedRoot = func(_, dev string, idx int) bool { return idx > 0 && (dev != "ifb0" || owns) }
			})
			writeFileT(t, filepath.Join(s.hncDir, "run", "tc_ifb_root_ifb0"), fmt.Sprint(hnc07Up))
			ctl := newAutorateCtl(s.hncDir)
			s.autorate = ctl
			ctl.bindServer(s)
			ctl.cfg.Enabled = true
			ctl.st.Enabled, ctl.st.CurDownMbps, ctl.st.CurUpMbps = true, 7, 2
			if err := ctl.saveConfigToDisk(ctl.cfg); err != nil {
				t.Fatal(err)
			}
			a := s.shaperArbiter()
			attempts := 0
			a.applyHook = func(_ string, _ bool, d, _ int, _ bool) error {
				attempts++
				k.put(hnc07Down, 1, kbpsToBytesPerSec(d))
				if attempts == 2 {
					switch phase {
					case "commit":
						return errHTBIncompleteRollback
					case "generation":
						k.idx["ifb0"] = hnc07NewIdx
					case "ownership":
						owns = false
					}
					k.put(k.idx["ifb0"], 1, kbpsToBytesPerSec(100000))
				}
				return nil
			}
			r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "autorate_enabled": "false", "rate_down": "20mbit", "rate_up": "0"})
			if attempts != 2 || r.OK || r.Status != actionStatusPartial || !ctl.Config().Enabled || !ctl.loadConfigFromDisk().Enabled || !a.autorateActive || a.autorateDown != 7 || a.autorateUp != 2 {
				t.Fatalf("切换失败必须还原动态意图，不能重写现场，调用 %d 次，返回 %+v，原动态状态 %+v", attempts, r, ctl.Snapshot())
			}

		})
	}
}
