//go:build linux || android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 通过控制入口设置策略和速率。内核读写、链路及防火墙由 HNC-08 替身隔离。
// 测试表分别列出保存的 Mbps 和现场的 kbit/s，避免把配置值当作队列读回。
func calibration620Env(t *testing.T, marker string) (*hnc08Kernel, string, uint16) {
	t.Helper()
	k, dir, minor := hnc08Env(t)
	nativeSideEffectBarrier(t, dir)
	if marker != "" {
		writeFileT(t, filepath.Join(dir, "run", "tc_qos_fallback"), marker+"\n")
	}
	return k, dir, minor
}

func calibration620Apply(t *testing.T, dir string, down string) actionResp {
	t.Helper()
	return actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": down, "rate_up": "2mbit"})
}

func calibration620Check(t *testing.T, k *hnc08Kernel, dir string, minor uint16, saved string, downKbit uint64) {
	t.Helper()
	if dn, up := hnc08Cfg(t, dir); dn != saved || up != "2" {
		t.Fatalf("持久化速率 %s/%s Mbps，期望 %s/2 Mbps", dn, up, saved)
	}
	if got, ok := k.rate(hnc08Down, minor); !ok || got != downKbit*125 {
		t.Errorf("下行 %d B/s，期望 %d kbit/s", got, downKbit)
	}
	if got, ok := k.rate(hnc08Up, minor); !ok || got != 250000 {
		t.Errorf("上行被修改为 %d B/s，期望 2 Mbps", got)
	}
}

func TestQoSCalibration620Generation(t *testing.T) {
	for _, tc := range []struct {
		name, marker, oldIface, oldIdx string
		want                           uint64
	}{
		{"current", "root_htb wlan2 11", "", "", 7500},
		{"other-interface", "root_htb wlan3 11", "", "", 10000},
		{"new-generation", "root_htb wlan2 19", "", "", 10000},
		{"malformed", "root_htb wlan2 11 extra", "", "", 10000},
		{"legacy", "root_htb", "wlan2", "11", 7500},
		{"legacy-no-owner", "root_htb", "", "11", 10000},
		{"legacy-no-index", "root_htb", "wlan2", "", 10000},
		{"legacy-other-owner", "root_htb", "wlan3", "11", 10000},
		{"legacy-old-index", "root_htb", "wlan2", "10", 10000},
		{"no-fallback", "", "wlan2", "11", 10000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, dir, minor := calibration620Env(t, tc.marker)
			if tc.oldIface != "" {
				writeFileT(t, filepath.Join(dir, "run", "tc_root_owned_wlan2"), tc.oldIface+"\n")
			}
			if tc.oldIdx != "" {
				writeFileT(t, filepath.Join(dir, "run", "tc_ifindex_wlan2"), tc.oldIdx+"\n")
			}
			if r := actionQosSet(dir, map[string]string{"scale": "75"}); !r.OK {
				t.Fatal(r)
			}
			if r := calibration620Apply(t, dir, "10mbit"); !r.OK || r.Steps["readback"] != actionStepVerified {
				t.Fatalf("直接应用失败 %+v", r)
			}
			calibration620Check(t, k, dir, minor, "10", tc.want)
		})
	}
}

func TestQoSCalibration620SavedAndCached(t *testing.T) {
	for _, tc := range []struct {
		name, mode                        string
		scale                             any
		runMode, runScale, request, saved string
		want                              uint64
	}{
		{"default", "", nil, "", "", "10mbit", "10", 10000},
		{"precise", "precise", nil, "", "", "10mbit", "10", 8500},
		{"numeric", "precise", 75, "", "", "10mbit", "10", 7500},
		{"old-string", "", "75", "", "", "10mbit", "10", 7500},
		{"old-percent", "", "75%", "", "", "10mbit", "10", 7500},
		{"cached-mode", "", nil, "precise", "", "10mbit", "10", 8500},
		{"cached-scale", "precise", nil, "", "90", "10mbit", "10", 9000},
		{"stale-mode", "compat", nil, "precise", "", "10mbit", "10", 10000},
		{"stale-scale", "precise", 75, "compat", "100", "10mbit", "10", 7500},
		{"min-request", "", 50, "", "", "64kbit", "0.064", 32},
		{"round-down", "precise", nil, "", "", "64kbit", "0.064", 54},
		{"round-half-up", "", 75, "", "", "66kbit", "0.066", 50},
		{"round-up", "", 75, "", "", "65kbit", "0.065", 49},
		{"scale-above-100", "", 120, "", "", "100mbit", "100", 120000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, dir, minor := calibration620Env(t, "root_htb wlan2 11")
			if tc.mode != "" {
				if err := rulesStore.SetTop(dir, "tc_qos_mode", tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			if tc.scale != nil {
				if err := rulesStore.SetTop(dir, "tc_qos_scale", tc.scale); err != nil {
					t.Fatal(err)
				}
			}
			if tc.runMode != "" {
				writeFileT(t, filepath.Join(dir, "run", "tc_qos_mode"), tc.runMode+"\n")
			}
			if tc.runScale != "" {
				writeFileT(t, filepath.Join(dir, "run", "tc_qos_scale"), tc.runScale+"\n")
			}
			if r := calibration620Apply(t, dir, tc.request); !r.OK || r.Steps["readback"] != actionStepVerified {
				t.Fatal(r)
			}
			calibration620Check(t, k, dir, minor, tc.saved, tc.want)
		})
	}
}

func TestQoSCalibration620ClearAndLegacyMinimum(t *testing.T) {
	k, dir, minor := calibration620Env(t, "root_htb wlan2 11")
	if r := actionQosSet(dir, map[string]string{"scale": "50"}); !r.OK {
		t.Fatal(r)
	}
	// 旧持久化规则可低至 1 kbit/s。控制接口仍应拒绝低于 64 kbit/s 的新请求。
	if r := calibration620Apply(t, dir, "1kbit"); r.OK {
		t.Fatal("放宽了新请求的最小值")
	}
	if r := tryNativeRuleSetEx(dir, hnc08MAC, "0.001", "2"); !r.OK || !r.Verified {
		t.Fatal(r)
	}
	calibration620Check(t, k, dir, minor, "0.001", 1)
	if r := calibration620Apply(t, dir, "0"); !r.OK {
		t.Fatal(r)
	}
	if got, ok := k.rate(hnc08Down, minor); ok {
		t.Fatalf("撤销下行后残留 %d B/s", got)
	}
	if got, ok := k.rate(hnc08Up, minor); !ok || got != 250000 {
		t.Fatalf("撤销下行时误改上行 %d B/s", got)
	}
}

func TestQoSCalibration620ScriptReadback(t *testing.T) {
	for _, mode := range []string{"warm", "after-restart", "wrong-ceil", "wrong-ceil-repaired"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, minor := calibration620Env(t, "root_htb wlan2 11")
			if r := actionQosSet(dir, map[string]string{"scale": "75", "mode": "precise"}); !r.OK {
				t.Fatal(r)
			}
			// 只将写入交给真实 ./bin/apply_device_rule.sh 和 JSON 事务，
			// 保持原生读回。TC 命令由本地夹具替代，模拟 12 Mbps 校准后的 9 Mbps。
			installLimitScriptFixture(t, dir, hnc08Down, hnc08Up)
			run := filepath.Join(dir, "run")
			if err := os.Remove(filepath.Join(run, "native_dp.disabled")); err != nil {
				t.Fatal(err)
			}
			if mode == "after-restart" {
				for _, name := range []string{"tc_qos_scale", "tc_qos_mode"} {
					if err := os.Remove(filepath.Join(run, name)); err != nil {
						t.Fatal(err)
					}
				}
				rulesStore.Invalidate(dir)
			}
			nlEnsureFWBaseHooksFn = func() bool { return false }
			k.put(hnc08Down, minor, hnc08Bps(t, "9"))
			badRate := mode == "wrong-ceil" || mode == "wrong-ceil-repaired"
			if badRate {
				k.put(hnc08Down, minor, hnc08Bps(t, "12"))
			}
			if mode == "wrong-ceil" {
				// 读回不符后会先尝试一次同代补偿。模拟旧速率也写不回，
				// 只有补偿仍未核实的分支才应保留恢复票据。
				mockScriptExit(t, dir, "HNC_MOCK_RESTORE_RC", "14")
			}
			r := calibration620Apply(t, dir, "12mbit")
			trace := hnc08ScriptCalls(filepath.Join(run, "script.trace"))
			if !strings.Contains(trace, "tc: set_limit wlan2 9 12 2 ") {
				t.Fatalf("未走预期兼容路径 %+v %s", r, trace)
			}
			_, err := os.Lstat(limitRepairPath(dir, 9))
			if badRate {
				if r.OK || r.Status != actionStatusPartial || r.Error != "verify failed" || !strings.Contains(r.Detail, "下行读回不一致") {
					t.Fatalf("未拒绝未校准的速率 %+v", r)
				}
				if !strings.Contains(trace, "tc: repair_limit wlan2 9 "+hnc08MAC+" 11 12") || !strings.Contains(trace, "tc: set_limit wlan2 9 10 2 ") {
					t.Fatalf("未在原双向接口上按旧配置尝试补偿 %s", trace)
				}
				_, pendingErr := os.Lstat(filepath.Join(run, "tc_restore_pending"))
				if mode == "wrong-ceil" {
					if err != nil || pendingErr != nil || r.Steps["repair"] != actionStepPending {
						t.Errorf("未保留核验失败记录 %+v %v %v", r, err, pendingErr)
					}
					checkLimitScriptTicket(t, dir, true)
				} else if !os.IsNotExist(err) || !os.IsNotExist(pendingErr) ||
					r.Steps["repair"] != actionStepVerified || r.Steps["rollback"] != actionStepCompensated {
					t.Errorf("收到已核验的补偿回执仍请求重放 %+v %v %v", r, err, pendingErr)
				}
				if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
					t.Errorf("未撤销错误提交 %s/%s", dn, up)
				}
				return
			}
			if !r.OK || r.Steps["readback"] != actionStepVerified || !os.IsNotExist(err) {
				t.Errorf("兼容脚本的正确结果被回滚 %+v %v", r, err)
			}
			calibration620Check(t, k, dir, minor, "12", 9000)
		})
	}
}

func TestQoSCalibration620Rollback(t *testing.T) {
	for _, tc := range []struct {
		name    string
		oldKbit uint64
		pending bool
	}{
		{"calibrated", 7500, false}, {"old-unscaled", 10000, true}, {"old-other", 3500, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, dir, minor := calibration620Env(t, "root_htb wlan2 11")
			if r := actionQosSet(dir, map[string]string{"scale": "75"}); !r.OK {
				t.Fatal(r)
			}
			k.put(hnc08Down, minor, tc.oldKbit*125)
			k.upsertErr[hnc08Up] = errors.New("模拟 IFB 拒绝改速")
			r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
			if r.OK || !r.Verified || !r.Compensated || r.PendingRepair != tc.pending {
				t.Errorf("回滚或原值漂移判断错误 %+v", r)
			}
			calibration620Check(t, k, dir, minor, "10", tc.oldKbit)
			for _, path := range []string{limitRepairPath(dir, 9), filepath.Join(dir, "run", "tc_restore_pending")} {
				if _, err := os.Lstat(path); tc.pending && err != nil || !tc.pending && !os.IsNotExist(err) {
					t.Errorf("恢复标志错误 %s %v", path, err)
				}
			}
		})
	}
}
