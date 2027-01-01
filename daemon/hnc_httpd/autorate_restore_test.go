package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 仅替换设备计数、RTT 和内核。保留实际的静态保存、控制器、仲裁、备份和读回。
func autoRestoreFixture(t *testing.T) (*server, *hnc07Kernel) {
	t.Helper()
	s, k := autoFixture(t, true)
	s.jsonCache, s.writeCounter = newJSONFileCache(), NewWriteCounter()
	t.Cleanup(func() { v6Registry.Delete(s) })
	writeFileT(t, filepath.Join(s.hncDir, "run", "native_dp.disabled"), "1")
	writeStub(t, s.hncDir, "webui_guard.sh", "echo WEBUI_GUARD=applied mode=all entries=0 v6=1\n")
	writeStub(t, s.hncDir, "hnc_ipc", "#!/bin/sh\nexit 0\n")
	a := s.shaperArbiter()
	send := a.applyHook
	a.applyHook = func(iface string, on bool, d, u int, prev bool) error {
		if on && d == 0 {
			k.put(hnc07Down, 1, DefaultHTBRootRateBps)
		}
		if on && u == 0 {
			k.put(hnc07Up, 1, DefaultHTBRootRateBps)
		}
		return send(iface, on, d, u, prev)
	}
	return s, k
}

func runAutoSamples(t *testing.T, s *server, probe func() float64) func(int, int) {
	t.Helper()
	withAutorateTestHooks(t)
	now := time.Unix(1798200000, 0)
	var down, up uint64
	autorateNowFn = func() time.Time { return now }
	autorateInspectIfaceFn = func(string) autorateIfaceState { return autorateIfaceState{Exists: true, FlagUp: true, HasIPv4: true} }
	autorateReadNetDevFn = func() ([]byte, error) {
		return formatSyntheticProcNetDev(hnc07Iface, up, down, "rmnet_data0", down, up), nil
	}
	autorateProbeRTTFn = func(string, []string, *int) (float64, bool) { return probe(), true }
	s.autorateStep(s.autorate.Config())
	return func(d, u int) {
		now = now.Add(2 * time.Second)
		down += uint64(d) * 250
		up += uint64(u) * 250
		s.autorateStep(s.autorate.Config())
	}
}

func setAutoRates(t *testing.T, s *server, minD, maxD, minU, maxU float64) {
	t.Helper()
	cfg := defaultAutorateConfig()
	cfg.Enabled = maxD > 0
	if cfg.Enabled {
		cfg.DownMinMbps, cfg.DownMaxMbps, cfg.UpMinMbps, cfg.UpMaxMbps = minD, maxD, minU, maxU
	}
	if r := s.autorate.ApplyConfig(cfg, hnc07Iface); !r.OK {
		t.Fatal(r)
	}
}

func checkAutoRoot(t *testing.T, k *hnc07Kernel, d, u int) {
	t.Helper()
	if down, up := k.rate(hnc07Down, 1)/125, k.rate(hnc07Up, 1)/125; down != uint64(d) || up != uint64(u) {
		t.Fatalf("根类为 %d/%d kbit/s，期望 %d/%d", down, up, d, u)
	}
}

func TestAutorateRestoreReplacesOnlyImportedSettings(t *testing.T) {
	for _, tc := range []struct {
		name        string
		saved, d, u int
	}{
		{"absent", -1, 9000, 3000}, {"off", 0, 11000, 1000000}, {"lower", 6, 6000, 2000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, k := autoRestoreFixture(t)
			if tc.saved >= 0 {
				setAutoRates(t, s, float64(tc.saved), float64(tc.saved), 2, 2)
			}
			b := policyBundle(t, s.hncDir)
			setAutoRates(t, s, 9, 9, 3, 3)
			if tc.saved == 0 {
				writeFileT(t, filepath.Join(s.hncDir, "run", "autorate.json"), `{"enabled":true,"cur_down_mbps":8,"cur_up_mbps":3}`)
			}
			if response := policyBackupPost(t, s, b); response["status"] != "applied" {
				t.Fatal(response)
			}
			checkAutoRoot(t, k, tc.d, tc.u)
			if _, err := s.shaperArbiter().ReplayAfterRestoreErr(time.Now(), hnc07Iface); err != nil {
				t.Fatal(err)
			}
			checkAutoRoot(t, k, tc.d, tc.u)
			if current := s.autorate.Snapshot(); current.Enabled != (tc.saved != 0) || current.Enabled != s.shaperArbiter().Snapshot().AutorateActive || current.Enabled != newAutorateCtl(s.hncDir).Config().Enabled {
				t.Fatal(current)
			}
		})
	}
}

func TestAutorateRestoreDuringProbe(t *testing.T) {
	s, k := autoRestoreFixture(t)
	setAutoRates(t, s, 7, 7, 3, 3)
	b := policyBundle(t, s.hncDir)
	setAutoRates(t, s, 6, 94, 4, 4)
	called := false
	step := runAutoSamples(t, s, func() float64 {
		called = true
		if r := policyBackupPost(t, s, b); r["status"] != "applied" {
			t.Fatal(r)
		}
		return 19
	})
	step(10500, 0)
	if !called || s.autorate.Snapshot().CurDownMbps != 7 {
		t.Fatal(s.autorate.Snapshot())
	}
	checkAutoRoot(t, k, 7000, 3000)
}

func TestAutorateStaticSwitchPreservesBackoff(t *testing.T) {
	for _, phase := range []string{"first", "second", "ignored", "changed_iface", "changed_owner", "incomplete"} {
		t.Run(phase, func(t *testing.T) {
			s, k := autoRestoreFixture(t)
			if r := actionGlobalShaperSet(s, map[string]string{"enabled": "false"}); !r.OK {
				t.Fatal(r)
			}
			setAutoRates(t, s, 6, 94, 4, 4)
			n := 0
			step := runAutoSamples(t, s, func() float64 {
				n++
				if n == 1 {
					return 18
				}
				return 210
			})
			for range 10 {
				step(int(k.rate(hnc07Down, 1)/125)*98/100, 0)
			}
			checkAutoRoot(t, k, 6000, 4000)
			a := s.shaperArbiter()
			send := a.applyHook
			attempt := 0
			a.applyHook = func(iface string, on bool, d, u int, prev bool) error {
				attempt++
				if phase == "first" && attempt == 1 {
					return errors.New("写入受阻")
				}
				if attempt == 2 && phase != "first" {
					switch phase {
					case "second":
						// 循环可能在第二次下发时读到临时关闭，耗尽旧通知后等下一次唤醒。
						if s.autorate.Config().Enabled {
							t.Fatal("第二次下发前未停用自适应")
						}
						select {
						case <-s.autorate.wakeCh:
						default:
						}
						stop := make(chan struct{})
						close(stop)
						s.AutorateLoop(stop)
					case "ignored":
						return nil
					case "incomplete":
						return errHTBIncompleteRollback
					case "changed_iface":
						k.idx[hnc07Iface] = hnc07NewIdx
					case "changed_owner":
						withMockDPTierHooks(t, func(h *dpTierHooks) {
							h.ifaceIndex = k.resolve
							h.ownedRoot = func(_, dev string, _ int) bool { return dev != "ifb0" }
						})
					}
					return errors.New("写入受阻")
				}
				return send(iface, on, d, u, prev)
			}
			r := actionGlobalShaperSet(s, map[string]string{"autorate_enabled": "false", "enabled": "true", "rate_down": "19mbit"})
			st := s.autorate.Snapshot()
			if r.OK || !st.Enabled || !newAutorateCtl(s.hncDir).Config().Enabled || st.CurDownMbps != 6 || st.CurUpMbps != 4 || st.State != "backoff" || st.BaseRTTMs != 18 {
				t.Fatalf("操作=%+v 回退后=%+v", r, st)
			}
			if phase == "changed_iface" || phase == "changed_owner" || phase == "incomplete" {
				if r.Status != "partial" || r.Steps["rollback"] == "verified" || attempt != 2 {
					t.Fatal(r, attempt)
				}
				return
			}
			if phase == "second" {
				select {
				case <-s.autorate.wakeCh:
				default:
					t.Fatal("回滚后控制器仍在等待启用通知")
				}
			}
			if r.Steps["rollback"] != "verified" {
				t.Fatal(r)
			}
			checkAutoRoot(t, k, 6000, 4000)
			// 重新建立计数基线并继续观察拥塞，首轮不能回到启动值。
			step(5900, 0)
			step(5900, 0)
			checkAutoRoot(t, k, 6000, 4000)
		})
	}
}

func TestAutorateLoadUsesAppliedRate(t *testing.T) {
	for _, tc := range []struct {
		name, d, u string
		kd, ku     int
		expected   float64
		probe      bool
	}{
		{"down", "20mbit", "0", 19800, 0, 0.99, true},
		{"up", "0", "3mbit", 0, 2970, 0.99, true},
		{"below_mbps", "500kbit", "0", 495, 0, 0.99, true},
		{"idle", "20mbit", "0", 2000, 0, 0.10, false},
		{"new_interface", "20mbit", "0", 19800, 0, 0.10, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, k := autoRestoreFixture(t)
			if r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": tc.d, "rate_up": tc.u}); !r.OK {
				t.Fatal(r)
			}
			setAutoRates(t, s, 5, 320, 2, 80)
			if tc.name == "new_interface" {
				k.idx[hnc07Iface] = hnc07NewIdx
			}
			n := 0
			step := runAutoSamples(t, s, func() float64 { n++; return 20 })
			step(tc.kd, tc.ku)
			z := s.autorate.Snapshot()
			if (n > 0) != tc.probe || max(z.LoadDown, z.LoadUp) != tc.expected || z.CurDownMbps < 100 || z.CurUpMbps < 30 {
				t.Fatalf("探测 %d 次，控制器 %+v", n, z)
			}
		})
	}
}

func TestBackupRootReplayPartialAndRetry(t *testing.T) {
	for _, phase := range []string{"error", "ignored", "unavailable"} {
		t.Run(phase, func(t *testing.T) {
			s, k := autoRestoreFixture(t)
			b := policyBundle(t, s.hncDir)
			if r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "26mbit"}); !r.OK {
				t.Fatal(r)
			}
			a := s.shaperArbiter()
			send := a.applyHook
			a.applyHook = func(iface string, on bool, d, u int, prev bool) error {
				switch phase {
				case "error":
					return errors.New("暂时拒写")
				case "unavailable":
					k.dumpErr[hnc07Down] = errors.New("读回不可用")
					return send(iface, on, d, u, prev)
				}
				return nil
			}
			r := policyBackupPost(t, s, b)
			if r["status"] != "partial" || len(r["warnings"].([]any)) == 0 {
				t.Fatal(r)
			}
			if phase != "unavailable" {
				checkAutoRoot(t, k, 26000, 1000000)
			}
			a.applyHook = send
			delete(k.dumpErr, hnc07Down)
			if retry := policyBackupPost(t, s, b); retry["status"] != "applied" {
				t.Fatal(retry)
			}
			checkAutoRoot(t, k, 11000, 1000000)
		})
	}
}

func TestRestoreQoSDefaultClearsOnlyReplacedRules(t *testing.T) {
	for _, mode := range []string{"compat", "precise"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := autoRestoreFixture(t)
			if err := os.Remove(filepath.Join(s.hncDir, "bin", "json_set.sh")); err != nil {
				t.Fatal(err)
			}
			if r := actionGlobalShaperSet(s, map[string]string{"enabled": "false"}); !r.OK {
				t.Fatal(r)
			}
			if r := actionQosSet(s.hncDir, map[string]string{"mode": mode}); !r.OK {
				t.Fatal(r)
			}
			b := policyBundle(t, s.hncDir)
			if r := actionQosSet(s.hncDir, map[string]string{"scale": "75"}); !r.OK {
				t.Fatal(r)
			}
			f := filepath.Join(s.hncDir, "run", "tc_qos_scale")
			if _, err := restoreValidatedBackupBundle(s.hncDir, map[string][]byte{"autorate.json": []byte(`{"enabled":false}`)}, s); err != nil {
				t.Fatal(err)
			}
			if data, err := os.ReadFile(f); err != nil || string(data) != "75\n" {
				t.Fatal("仅恢复自适应误改了校准", err)
			}
			if r := policyBackupPost(t, s, b); r["status"] != "applied" {
				t.Fatal(r)
			}
			rules, err := rulesStore.ReadAll(s.hncDir)
			if err != nil {
				t.Fatal(err)
			}
			cur := resolveTCQoS(s.hncDir, rules, nil)
			expect := 100
			if mode == "precise" {
				expect = 85
			}
			if cur.mode != mode || cur.explicit || cur.scale != expect {
				t.Fatalf("恢复后校准 %+v", cur)
			}
		})
	}
}

func TestAutorateRestoreKeepsThermalCap(t *testing.T) {
	s, k := autoRestoreFixture(t)
	setAutoRates(t, s, 0, 0, 0, 0)
	b := policyBundle(t, s.hncDir)
	if r := actionGlobalShaperSet(s, map[string]string{"enabled": "true", "rate_down": "25mbit"}); !r.OK {
		t.Fatal(r)
	}
	setAutoRates(t, s, 6, 6, 3, 3)
	arb := s.shaperArbiter()
	arb.UpdateThermoStage2(time.Now(), true, 48, false)
	checkAutoRoot(t, k, 6000, 3000)
	if r := policyBackupPost(t, s, b); r["status"] != "applied" {
		t.Fatal(r)
	}
	if snap := arb.Snapshot(); !snap.ThermoStage2Active || snap.AutorateActive {
		t.Fatal(snap)
	}
	checkAutoRoot(t, k, 6600, 15000)
}

func TestAutorateRestoreRejectsInvalidConfig(t *testing.T) {
	s, k := autoRestoreFixture(t)
	setAutoRates(t, s, 6, 6, 3, 3)
	for _, raw := range []string{
		`{"enabled":true,"down_min_mbps":5,"down_max_mbps":0}`,
		`{"enabled":true,"up_min_mbps":2,"up_max_mbps":1}`,
		`{"enabled":true,"down_max_mbps":null}`,
		`{"enabled":true,"rtt_delta_ms":999}`,
	} {
		if _, err := restoreValidatedBackupBundle(s.hncDir, map[string][]byte{"autorate.json": []byte(raw)}, s); err == nil {
			t.Fatalf("应拒绝导入无效参数 %s", raw)
		}
		if cfg := newAutorateCtl(s.hncDir).Config(); !cfg.Enabled || cfg.DownMaxMbps != 6 {
			t.Fatal(cfg)
		}
		checkAutoRoot(t, k, 6000, 3000)
	}
}

func TestAutorateMultiWiFiLoad(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		d1, u1, d2, u2         int
		down, up, loadD, loadU float64
		probe                  bool
	}{
		{"both", 5390, 990, 5390, 2970, 10.78, 3.96, 0.98, 0.99, true},
		{"secondary_only", 0, 0, 4950, 3600, 4.95, 3.6, 0.45, 0.90, true},
		{"other_devices", 0, 0, 0, 0, 0, 0, 0, 0, false},
		{"recreated_secondary", 550, 0, 4950, 3600, 0.55, 0, 0.10, 0, false},
		{"primary_missing_down", 12500, 900, 4950, 2700, 4.95, 3.6, 0.90, 0.90, true},
		{"secondary_missing_up", 5390, 400, 5390, 7000, 10.78, 0.40, 0.98, 0.10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, k := autoRestoreFixture(t)
			s.shaperArbiter().applyHook = nil
			k.idx["wlan3"] = 15
			k.put(hnc07Down, 1, 5500*125)
			k.put(15, 1, 5500*125)
			k.put(hnc07Up, 1, 4000*125)
			old := v6CollectProbeInputsFn
			t.Cleanup(func() { v6CollectProbeInputsFn = old })
			v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput {
				return []V6IfaceProbeInput{
					{Name: hnc07Iface, Ifindex: hnc07Down, OperUp: true, IPv4CIDRs: []string{"192.168.43.1/24"}},
					{Name: "wlan3", Ifindex: 15, OperUp: true, IPv4CIDRs: []string{"192.168.44.1/24"}},
					{Name: "rndis0", Ifindex: 16, OperUp: true, IPv4CIDRs: []string{"192.168.47.1/24"}},
					{Name: "wlan4", Ifindex: 17, OperUp: true, MasterBridge: hnc07Iface, IPv4CIDRs: []string{"192.168.43.1/24"}},
				}
			}
			receipt := "echo GLOBAL_SHAPER=on down=11mbit up=4mbit\n"
			switch tc.name {
			case "primary_missing_down":
				receipt = "echo GLOBAL_SHAPER=partial\necho GLOBAL_SHAPER_MISSING=down wlan2 11\nexit 8\n"
			case "secondary_missing_up":
				receipt = "echo GLOBAL_SHAPER=partial\necho GLOBAL_SHAPER_MISSING=up wlan3 15\nexit 8\n"
			}
			writeStub(t, s.hncDir, "tc_manager.sh", receipt)
			setAutoRates(t, s, 5, 35, 4, 4)
			withAutorateTestHooks(t)
			now := time.Unix(1798200000, 0)
			n := 0
			autorateNowFn = func() time.Time { return now }
			autorateInspectIfaceFn = func(string) autorateIfaceState { return autorateIfaceState{Exists: true, FlagUp: true, HasIPv4: true} }
			autorateProbeRTTFn = func(string, []string, *int) (float64, bool) { n++; return 20, true }
			var factor uint64
			autorateReadNetDevFn = func() ([]byte, error) {
				raw := formatSyntheticProcNetDev(hnc07Iface, uint64(tc.u1)*factor, uint64(tc.d1)*factor, "wlan3", uint64(tc.u2)*factor, uint64(tc.d2)*factor)
				return append(raw, formatSyntheticProcNetDev("rndis0", 8000*factor, 8000*factor, "wlan4", 8000*factor, 8000*factor)...), nil
			}
			s.autorateStep(s.autorate.Config())
			now = now.Add(2 * time.Second)
			factor = 250
			if tc.name == "recreated_secondary" {
				k.idx["wlan3"] = hnc07NewIdx
			}
			s.autorateStep(s.autorate.Config())
			got := s.autorate.Snapshot()
			if got.ActualDownMbps != tc.down || got.ActualUpMbps != tc.up || got.LoadDown != tc.loadD || got.LoadUp != tc.loadU || (n > 0) != tc.probe {
				t.Fatalf("实测 %.2f/%.2f Mbps，负载 %.2f/%.2f，探测 %d 次", got.ActualDownMbps, got.ActualUpMbps, got.LoadDown, got.LoadUp, n)
			}
		})
	}
}
