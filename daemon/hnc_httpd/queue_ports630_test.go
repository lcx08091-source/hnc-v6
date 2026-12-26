//go:build linux || android

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 从实际的双下游重放开始，主口和副口各有下行叶子，上传共用一个 IFB。
func TestQueue630MultipleDownstreams(t *testing.T) {
	for _, mode := range []string{"edit", "clear", "sqm", "last", "replaced", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			dir := delayHTTPEnv(t)
			for path, value := range map[string]string{
				"run/hnc_state": "ACTIVE:wlan2", "net/wlan3/ifindex": "7", "run/tc_ifindex_wlan3": "7",
				"run/tc_class_owned_wlan3.7.5": "5", "run/tc_root_owned_wlan3": "wlan3", "run/tc_mirred_wlan3.7": "2 all matchall",
				"tc-wlan3.clsact": "", "tc-wlan3.rate": "3Mbit", "tc-wlan3.leaf": "netem delay 0ms limit 100",
			} {
				writeFileT(t, filepath.Join(dir, path), value+"\n")
			}
			if mode == "last" {
				writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"`+delayTestMAC+`":{"mark_id":5,"ip":"192.168.43.5","delay_enabled":true,"loss_pct":100}}}`)
			}
			ports := []string{"wlan2", "wlan3"}
			s := newServer(dir)
			sqm := func(enabled string) actionResp {
				return actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": enabled})
			}
			const second = "tc-wlan3.leaf"
			if mode == "sqm" {
				mustOK(t, delayRequest(t, s, "delay_clear"), "清除弱网")
				mustOK(t, sqm("true"), "启用低延迟")
				if err := replayNativeSQM(dir, ports, delayTestMAC, "192.168.43.5", 5); err != nil {
					t.Fatal(err)
				}
				if !strings.HasPrefix(delayRead(t, dir, second), "cake") {
					t.Fatal("副口没有重放低延迟")
				}
				mustOK(t, sqm("false"), "关闭低延迟")
			} else {
				mustOK(t, actionDelaySet(dir, map[string]string{"mac": delayTestMAC, "delay_ms": "100", "jitter_ms": "0", "loss_pct": "100"}), "设置弱网")
				if err := replayNativeDelay(dir, ports, delayTestMAC, "192.168.43.5", 5); err != nil {
					t.Fatal(err)
				}
				before := delayRead(t, dir, second)
				if !strings.Contains(before, "loss 100%") {
					t.Fatal(before)
				}
				switch mode {
				case "replaced":
					writeFileT(t, filepath.Join(dir, "net/wlan3/ifindex"), "12\n")
					mustOK(t, delayRequest(t, s, "delay_clear"), "旧接口已离开")
					if delayRead(t, dir, second) != before {
						t.Fatal("不能修改同名新接口")
					}
					return
				case "unknown":
					writeFileT(t, filepath.Join(dir, "run/tc_class_owned_wlan3.7.5"), "6\n")
					if r := delayRequest(t, s, "delay_clear"); r.OK || delayRead(t, dir, second) != before {
						t.Fatalf("冲突时误报成功或改写副口 %+v", r)
					}
					dm, _, err := rulesStore.GetDeviceMap(dir, delayTestMAC)
					if err != nil || !anyToRuleBool(dm["delay_enabled"]) {
						t.Fatalf("丢失原有策略 %v %v", dm, err)
					}
					return
				case "edit":
					mustOK(t, delayRequest(t, s, "delay_set"), "修改弱网")
				default:
					mustOK(t, delayRequest(t, s, "delay_clear"), "清除弱网")
				}
			}
			for _, dev := range []string{"wlan2", "wlan3", "ifb0"} {
				file := "tc-" + dev + ".leaf"
				if mode == "last" {
					if _, err := os.Stat(filepath.Join(dir, file)); !os.IsNotExist(err) {
						t.Errorf("最后一条策略删除后仍有 %s", file)
					}
					continue
				}
				leaf := delayRead(t, dir, file)
				if mode == "edit" {
					want := "delay 41ms 7ms"
					if dev == "ifb0" {
						want = "delay 40ms 7ms"
					}
					if !strings.Contains(leaf, want) || !strings.Contains(leaf, "loss 0.5%") {
						t.Errorf("%s %s", dev, leaf)
					}
				} else if !strings.HasPrefix(leaf, "netem delay 0ms") || strings.Contains(leaf, "loss") {
					t.Errorf("%s 未清除 %s", dev, leaf)
				}
				if delayRead(t, dir, "tc-"+dev+".rate") != "3Mbit" {
					t.Errorf("%s 的限速被改变", dev)
				}
			}
		})
	}
}
