//go:build linux || android

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// 限速保留父类。解除弱网或 SQM 时，换主的地址不应继续受 A 的限速约束。
func TestDelayOwnership620ClearSharedParent(t *testing.T) {
	for _, mode := range []string{"delay_clear", "sqm_off", "lost_redirect", "new_addr"} {
		t.Run(mode, func(t *testing.T) {
			dir := delayHTTPEnv(t)
			s := newServer(dir)
			mustOK(t, delayRequest(t, s, "delay_set"), "delay on")
			if mode == "sqm_off" {
				mustOK(t, delayRequest(t, s, "delay_clear"), "delay off")
				mustOK(t, actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "true"}), "SQM on")
			}
			const addr = "c0a82b05/ffffffff"
			for _, dev := range []string{"wlan2", "ifb0"} {
				if !strings.Contains(delayRead(t, dir, "tc-"+dev+".filters"), addr) {
					t.Fatalf("缺少原始 %s 地址匹配", dev)
				}
			}
			writeStub(t, dir, "v6_sync.sh", "exit 1\n")
			limitTestDevices(t, dir, `{"02:55:66:77:88:99":{"ip":"192.168.43.5","online":true}}`)
			if mode == "new_addr" {
				limitTestDevices(t, dir, `{"02:55:66:77:88:99":{"ip":"192.168.43.5","online":true},"aa:bb:cc:00:00:05":{"ip":"192.168.43.88","online":true}}`)
			}
			switch mode {
			case "delay_clear", "new_addr":
				mustOK(t, delayRequest(t, s, "delay_clear"), "delay off")
			case "sqm_off":
				mustOK(t, actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "false"}), "SQM off")
			case "lost_redirect":
				writeFileT(t, filepath.Join(dir, "tc-wlan2.no-redirect"), "1")
				r := delayRequest(t, s, "delay_set")
				if !r.OK || r.Status != actionStatusPartial || r.stepState("up") != actionStepUnsupported {
					t.Fatalf("上行已不可用 %+v", r)
				}
			}
			for _, dev := range []string{"wlan2", "ifb0"} {
				rows := delayRead(t, dir, "tc-"+dev+".filters")
				if mode == "new_addr" && !strings.Contains(rows, "c0a82b58/ffffffff") {
					t.Errorf("%s 易主后未替换为新地址 %q", dev, rows)
				}
				if strings.Contains(rows, addr) || !strings.Contains(rows, "classid 1:5") {
					t.Errorf("%s 旧地址残留或设备标记丢失 %q", dev, rows)
				}
			}
			dm, ok, err := rulesStore.GetDeviceMap(dir, delayTestMAC)
			if err != nil || !ok || anyToRuleInt(dm["mark_id"]) != 5 || !anyToRuleBool(dm["limit_enabled"]) || anyToRuleInt(dm["down_mbps"]) != 3 || anyToRuleInt(dm["up_mbps"]) != 3 {
				t.Fatalf("原限速受损 %+v %v", dm, err)
			}
		})
	}
}
