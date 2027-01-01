//go:build linux || android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 联合测试设备队列和真实 police 计划。预检、下行已写、入口规则已写三个
// 时点失败时，允许的补偿和回退不同。
func TestNativeLimitPoliceTransaction(t *testing.T) {
	for _, mode := range []string{"unsupported", "no-clsact", "redirect", "partial", "success"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, minor := hnc08Env(t)
			mid, _ := midFromHTBClassMinor(minor)
			delete(k.idx, "ifb0")
			police := newMockPoliceKernel(t)
			nlResolveIfaceIndexFn = k.resolve
			applyNativeIngressPoliceFn = nil
			wait := nativeSideEffectBarrier(t, dir)
			writeStub(t, dir, "hnc_ipc", "#!/bin/sh\nexit 0\n")
			writeFileT(t, filepath.Join(dir, "run", "capabilities.json"), `{"ifb_supported":false,"uplink_police_supported":true}`)
			switch mode {
			case "unsupported":
				setLimitCaps(t, dir, false)
			case "no-clsact":
				nativeCollectDevIPv6Fn = func(string, string, string) []string { return []string{limitTestIPv6} }
			case "redirect":
				k.upsertHook = func(_ int, _ hnc08Call) error {
					police.filters = []tcIngressFilter{{priority: 2, protocol: rtnlEthPAll, redirect: 13, kind: "matchall"}}
					return nil
				}
			case "partial":
				police.result = func(cmd string) (bool, error) {
					if strings.Contains(cmd, "u32 match ip src") {
						return true, errors.New("拒绝 IPv4 分类器")
					}
					return false, nil
				}
			}
			fw := 0
			nlPipeFirewallOnlyFn = func(_, _, _, _ string, _ int, _, _ bool) error { fw++; return nil }

			r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
			wait()
			wantDown, wantUp := "10", "2"
			switch mode {
			case "unsupported", "no-clsact":
				if r.OK || r.Busy || r.Precondition != "" || r.PendingRepair || fw != 0 || k.countUpserts(0)+k.countDeletes(0)+len(police.calls) != 0 {
					t.Fatalf("预检拒绝应允许兼容回退，且不修改内核 %+v", r)
				}
			case "redirect":
				if r.OK || !r.DownTouched || r.UpTouched || r.PoliceTouched || !r.Compensated || !r.Verified || r.PendingRepair || len(police.calls) != 0 {
					t.Fatalf("上行预检失效时应只恢复下行 %+v", r)
				}
			case "partial":
				if r.OK || !r.UpTouched || !r.PoliceTouched || !r.PendingRepair || len(police.filters) == 0 || r.Steps["up"] != actionStepFailed {
					t.Fatalf("部分写入 police 后必须等待恢复 %+v", r)
				}
			case "success":
				wantDown, wantUp = "20", "5"
				if !r.OK || !r.Verified || !r.PoliceTouched || r.PendingRepair || r.Steps["up"] != actionStepApplied {
					t.Fatalf("未完成上行核验 %+v", r)
				}
				if f := police.filterAt(t, nativeIngressPolicePrioBase+uint16(mid)); f.source != hnc08IP || f.rate != 625000 || !f.drop {
					t.Fatalf("入口规则与设备或速率不符 %+v", f)
				}
			}
			if down, up := hnc08Cfg(t, dir); down != wantDown || up != wantUp {
				t.Fatalf("设备配置为 %s/%s，期望 %s/%s", down, up, wantDown, wantUp)
			}
			if rate, ok := k.rate(hnc08Down, minor); !ok || rate != hnc08Bps(t, wantDown) {
				t.Fatalf("下行读回与配置不符 %d", rate)
			}
			wantRepair := mode == "partial"
			for _, path := range []string{limitRepairPath(dir, mid), filepath.Join(dir, "run", "tc_restore_pending")} {
				if _, err := os.Stat(path); wantRepair && err != nil || !wantRepair && !os.IsNotExist(err) {
					t.Fatalf("恢复记录不符 %s %v", path, err)
				}
			}
		})
	}
}
