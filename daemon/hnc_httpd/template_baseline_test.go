//go:build linux || android

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTemplateManualBaseline(t *testing.T) {
	for _, tc := range []struct {
		name, down, up string
		partial        bool
	}{
		{"same-down", "3", "4", false},
		{"same-up", "6", "1", false},
		{"same-both", "3", "1", false},
		{"different", "6", "4", false},
		{"clear", "0", "0", false},
		{"partial", "3", "1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, dir, minor := hnc08Env(t)
			if err := os.WriteFile(filepath.Join(dir, "bin", "hnc_ipc"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
				t.Fatal(err)
			}
			s := newServer(dir)
			windows := `[{"start":"21:30","end":"06:45","down_mbps":3,"up_mbps":1}]`
			if code, r := hnc01PostAction(t, s, "schedule_set", map[string]string{"mac": hnc08MAC, "windows": windows}); code != 200 || !r.OK {
				t.Fatalf("时段未保存 %d %+v", code, r)
			}
			check := func(wd, wu string) {
				t.Helper()
				down, up := hnc08Cfg(t, dir)
				kd, d := k.rate(hnc08Down, minor)
				ku, u := k.rate(hnc08Up, minor)
				if down != wd || up != wu || d != (wd != "0") || u != (wu != "0") || d && kd != hnc08Bps(t, wd) || u && ku != hnc08Bps(t, wu) {
					t.Fatalf("期望 %s/%s，规则 %s/%s，队列 %d/%d", wd, wu, down, up, kd, ku)
				}
			}
			mono := fakeMono(t)
			startMono := *mono
			s.limitCtl.tick(at(28, 21, 29))
			check("10", "2")
			*mono += time.Minute
			s.limitCtl.tick(at(28, 21, 30))
			check("3", "1")
			dirty := filepath.Join(dir, "run", "app_limit.dirty")
			if tc.partial {
				writeFileT(t, filepath.Join(dir, "data", "app_limits.json"), `{"version":1,"items":[{"mac":"`+hnc08MAC+`","app_id":"bilibili","down_mbps":4}]}`)
				if err := os.Mkdir(dirty, 0700); err != nil {
					t.Fatal(err)
				}
			}
			code, r := hnc01PostAction(t, s, "template_apply", map[string]string{"mac": hnc08MAC, "rate_down": tc.down + "mbit", "rate_up": tc.up + "mbit"})
			if tc.partial {
				if r.OK || r.Status != actionStatusPartial || r.Steps["app_limits"] != actionStepFailed || r.Steps["readback"] != actionStepVerified {
					t.Fatalf("应用队列通知失败未明确回报 %d %+v", code, r)
				}
				if err := os.Remove(dirty); err != nil {
					t.Fatal(err)
				}
			} else if code != 200 || !r.OK {
				t.Fatalf("模板未提交 %d %+v", code, r)
			}
			check(tc.down, tc.up)
			*mono += time.Minute
			s.limitCtl.tick(at(28, 21, 31))
			check("3", "1")
			s = newServer(dir)
			*mono = startMono + at(29, 6, 45).Sub(at(28, 21, 29))
			s.limitCtl.tick(at(29, 6, 45))
			check(tc.down, tc.up)
		})
	}
}

func TestTemplateRejectInvalidWithoutClearing(t *testing.T) {
	_, dir, _ := hnc08Env(t)
	s := newServer(dir)
	for _, p := range []map[string]string{
		{"mac": hnc08MAC},
		{"mac": hnc08MAC, "rate_down": "0", "rate_up": "bad"},
		{"mac": "AA:BB:CC:DD:EE:08", "rate_down": "0"},
	} {
		if code, r := hnc01PostAction(t, s, "template_apply", p); code != 400 || r.OK || r.Error != "bad params" {
			t.Fatalf("非法模板 %v 返回 %d %+v", p, code, r)
		}
	}
	if down, up := hnc08Cfg(t, dir); down != "10" || up != "2" {
		t.Fatalf("错误模板改写了原始规则 %s/%s", down, up)
	}
}
