package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 只在隔离目录与内核替身上改动。读取故障不能被解释为最后一个持有者离开。
func TestAppOwner620FIFO(t *testing.T) {
	for _, name := range []string{"run/app_limits.devs", "run/app_qos.state", "run/app_qos.pending", "data/app_limits.json", "data/app_limits.flat", "run/app_limits.tree"} {
		t.Run(name, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, hnc08Iface)
			requireReadonlyFIFO620(t, filepath.Join(dir, name), func() {
				_ = deviceHasSecondaryQdiscOwner(dir, hnc08Iface, hnc08MAC, 9, nil)
			})
		})
	}
}

func TestAppOwner620NoAccidentalDelete(t *testing.T) {
	for _, tt := range []struct{ file, value string }{
		{"data/app_limits.json", "{"}, {"data/app_limits.json", "null"},
		{"data/app_limits.json", `{"items":[],"items":[]}`}, {"data/app_limits.json", `{"Items":[],"items":[]}`},
		{"data/app_limits.json", `{"version":null}`}, {"data/app_limits.json", `{"items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"video","down_mbps":null}]}`},
		{"run/app_qos.pending", "symlink"}, {"run/app_qos.pending", "wlan2 abc\n"},
		{"data/app_limits.flat", "device not-a-rate"},
		{"run/app_limits.devs", "wlan2 0\n"}, {"run/app_qos.state", "wlan2 unknown\n"},
		{"run/app_limits.tree", "symlink"}, {"run/app_qos.state", "symlink"},
		{"data/app_limits.json", "symlink"}, {"data/app_limits.flat", "oversized"},
	} {
		t.Run(tt.file+"-"+tt.value, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			nativeSideEffectBarrier(t, dir)
			path := filepath.Join(dir, tt.file)
			switch tt.value {
			case "symlink":
				other := filepath.Join(dir, "run", "foreign")
				writeFileT(t, other, "")
				if err := os.Symlink(other, path); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				writeFileT(t, path, strings.Repeat(" ", (1<<20)+1))
			default:
				writeFileT(t, path, tt.value)
			}
			trace := hnc08Script(t, dir, 1)
			r := actionRuleClear(dir, map[string]string{"mac": hnc08MAC})
			if dn, up := hnc08Cfg(t, dir); r.OK || r.Error != "conflict" || len(k.deletes)+len(k.upserts) != 0 || dn != "10" || up != "2" || hnc08ScriptCalls(trace) != "" {
				t.Errorf("在状态不可确认时改动限速 %+v, 写=%d 删=%d 目标=%s/%s", r, len(k.upserts), len(k.deletes), dn, up)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if r = actionRuleClear(dir, map[string]string{"mac": hnc08MAC}); !r.OK {
				t.Fatal("状态修复后无法撤销", r)
			}
		})
	}
}

func TestAppOwner620SharedData(t *testing.T) {
	dir := setupNativeTierTestEnv(t, hnc08Iface)
	writeFileT(t, filepath.Join(dir, "data", "app_limits.json"), `{"version":1,"items":[{"mac":"aa:bb:cc:dd:ee:11","app_id":"video","down_mbps":5}]}`)
	writeFileT(t, filepath.Join(dir, "data", "app_limits.flat"), "aa:bb:cc:dd:ee:22 video 2\n")
	writeFileT(t, filepath.Join(dir, "run", "app_qos.state"), "wlan2 100\n")
	writeFileT(t, filepath.Join(dir, "run", "app_limits.tree"), "DEV wlan2 33 33 -\nAPP wlan2 1:33 1:9001\nDEV wlan3 44 44 -\n")
	for _, tc := range []struct {
		mac   string
		id    int
		iface string
		want  bool
	}{
		{"11", 11, "wlan2", true}, {"22", 22, "wlan2", true}, {"33", 33, "wlan2", true}, {"33", 33, "wlan3", false},
		{"44", 44, "wlan3", false}, {"01", 1, "wlan2", true}, {"01", 1, "wlan3", false}, {"01", 1, "", true}, {"55", 55, "", false},
	} {
		if got := deviceHasSecondaryQdiscOwner(dir, tc.iface, "aa:bb:cc:dd:ee:"+tc.mac, tc.id, nil); got != tc.want {
			t.Errorf("应用持有者归属错误 %+v, 得到 %v", tc, got)
		}
	}
}

func TestAppOwner620DelayAndSQM(t *testing.T) {
	for _, op := range []string{"delay_set", "delay_clear", "sqm_on", "sqm_off"} {
		t.Run(op, func(t *testing.T) {
			fields := `"limit_enabled":false`
			switch op {
			case "delay_clear":
				fields += `,"delay_enabled":true,"delay_ms":60`
			case "sqm_off":
				fields += `,"sqm_enabled":true`
			}
			dir := delayTestEnv(t, fields, "exit 1")
			writeFileT(t, filepath.Join(dir, "data", "app_limits.json"), "{")
			p := delayParams(delayTestMAC)
			var r actionResp
			switch op {
			case "delay_set":
				r = actionDelaySet(dir, p)
			case "delay_clear":
				r = actionDelayClear(dir, p)
			default:
				p["enabled"] = map[bool]string{true: "true", false: "false"}[op == "sqm_on"]
				r = actionDeviceSQMSet(dir, p)
			}
			if r.OK || r.Error != "conflict" || aqCalls(t, dir) != "" {
				t.Fatalf("未核对应用持有者就操作叶子 %+v %s", r, aqCalls(t, dir))
			}
		})
	}
}

func TestAppOwner620OrderedSnapshot(t *testing.T) {
	dir := setupNativeTierTestEnv(t, hnc08Iface)
	data := filepath.Join(dir, "data")
	path := filepath.Join(data, "app_limits.json")
	for _, raw := range []string{`{"items":null}`, `{"version":0,"items":[]}`, `{"Items":[{"mac":"aa:bb:cc:dd:ee:05","app_id":"old"}]}`} {
		writeFileT(t, path, raw)
		if a, err := readAppOwners(dir); err != nil || a.activeLimits() {
			t.Fatalf("空白兼容配置异常 %v %s", err, raw)
		}
	}
	writeFileT(t, path, `{"version":1,"items":[{"mac":"AA-BB-CC-DD-EE-05","app_id":"user:Video","down_mbps":1.3e-5},{"app_id":"chat","mac":"aa:bb:cc:dd:ee:05","down_mbps":4},{"mac":"aa:bb:cc:dd:ee:06","app_id":"other","down_mbps":0}]}`)
	flat := filepath.Join(data, "app_limits.flat")
	a := "aa:bb:cc:dd:ee:05 chat 4.00\n"
	b := "aa:bb:cc:dd:ee:05 user:Video 0.000013\n"
	writeFileT(t, flat, a+b)
	cfg, err := readRestoreAppLimits(dir)
	if err != nil || len(cfg.Items) != 3 || cfg.Items[0].AppID != "user:Video" || cfg.Items[1].AppID != "chat" {
		t.Fatalf("等价快照应按 JSON 顺序恢复 %+v %v", cfg, err)
	}
	for _, bad := range []string{"", a, a + a, a + b + a, strings.ReplaceAll(a+b, "4.00", "4.1"), strings.ReplaceAll(a+b, "chat", "other"), strings.ReplaceAll(a+b, "4.00", "0x1p2")} {
		writeFileT(t, flat, bad)
		if _, err := readRestoreAppLimits(dir); err == nil {
			t.Fatalf("接受不一致或损坏的清单 %q", bad)
		}
	}
}
