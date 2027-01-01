package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestSelfcheckCapture620(t *testing.T) {
	f := fixtureColorOSQualcomm("/data/local/hnc")
	now := f.now.Unix()
	full := fmt.Sprintf(`{"mode":"ok","generated_at":%d,"stats_sampled_at":%d,"last_capture_event_at":%d,"stats":{"packets":10}}`, now, now, now)
	for _, tc := range []struct{ name, data, status, fragment string }{
		{"active", full, scOK, "近期"},
		{"legacy", fmt.Sprintf(`{"mode":"af_packet","generated_at":%d,"stats":{"packets":5}}`, now), scInfo, "无法识别"},
		{"waiting", strings.Replace(full, `"packets":10`, `"packets":0`, 1), scInfo, "尚未捕获"},
		{"silent", strings.Replace(full, fmt.Sprintf(`"last_capture_event_at":%d`, now), fmt.Sprintf(`"last_capture_event_at":%d`, now-46), 1), scInfo, "近期没有"},
		{"sample-old", strings.Replace(full, fmt.Sprintf(`"stats_sampled_at":%d`, now), fmt.Sprintf(`"stats_sampled_at":%d`, now-46), 1), scWarn, "过期"},
		{"idle", fmt.Sprintf(`{"mode":"blind","blind_reason":"no hotspot iface detected","generated_at":%d}`, now), scInfo, "等待可用的热点接口"},
		{"disabled", fmt.Sprintf(`{"mode":"disabled","generated_at":%d}`, now), scInfo, "关闭"},
		{"degraded", strings.Replace(full, `"mode":"ok"`, `"mode":"ok","health":"degraded"`, 1), scWarn, "无法确认"},
		{"future", strings.Replace(full, fmt.Sprint(now), fmt.Sprint(now+6), 1), scWarn, "设备时间"},
		{"duplicate", strings.Replace(full, `"packets":10`, `"packets":0,"packets":10`, 1), scWarn, "状态文件"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.files[f.h("run", "dpi_state.json")] = tc.data
			c := &scCtx{env: f.scEnv(), ctx: context.Background()}
			for _, item := range scSectionIdent(c) {
				if item.ID != "dpi_state" {
					continue
				}
				if item.Status != tc.status || !strings.Contains(item.Value+item.Detail, tc.fragment) {
					t.Errorf("识别自检 %+v，期望 %s 并包含 %q", item, tc.status, tc.fragment)
				}
				return
			}
			t.Fatal("缺少识别自检")
		})
	}
}

func TestSelfcheckDistinguishesDPIDMaintenance(t *testing.T) {
	f := fixtureColorOSQualcomm("/data/local/hnc")
	c := &scCtx{env: f.scEnv(), ctx: context.Background()}
	d := scProcDef{Proc: "hnc_dpid"}
	if got := c.findPID(d); got != 5151 {
		t.Fatalf("launcher child = %d", got)
	}
	f.files["/proc/5151/cmdline"] += "-manual-rebind\x00wlan2\x00-rebind-id\x00local-test\x00"
	if got := c.findPID(d); got != 0 {
		t.Fatalf("one-shot command treated as daemon: %d", got)
	}
}
