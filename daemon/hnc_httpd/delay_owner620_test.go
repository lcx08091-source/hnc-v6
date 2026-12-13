package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDelaySQM620Ownership(t *testing.T) {
	const victim = `"aa:bb:cc:00:00:06":{"mark_id":5}`
	const self = `"aa:bb:cc:00:00:05":{"mark_id":5,"limit_enabled":false}`
	for _, action := range []string{"rule_sqm", "delay_set", "delay_clear"} {
		for _, tc := range []struct {
			name, devices string
			during        bool
		}{
			{"colliding", self + "," + victim, false},
			{"reuse", victim, true},
			{"conflicting", self + "," + victim, true},
			{"new_limit", `"aa:bb:cc:00:00:05":{"mark_id":5,"limit_enabled":true,"down_mbps":30}`, true},
		} {
			t.Run(action+"/"+tc.name, func(t *testing.T) {
				dir := delayTestEnv(t, `"limit_enabled":false`, `case "$1" in
        set_delay) echo DELAY_APPLY_MODE=full;echo DELAY_VERIFY=verified ;;
        set_sqm) echo SQM_APPLY_MODE=on;echo SQM_QDISC=cake;echo SQM_QDISC_UP=cake ;;
        remove) echo LIMIT_VERIFY=verified ;;
        esac`)
				path := filepath.Join(dir, "data", "rules.json")
				next := `{"devices":{` + tc.devices + `}}`
				if tc.during {
					writeFileT(t, path+".next", next)
					writeStub(t, dir, "device_detect.sh", `mv "$HNC_DIR/data/rules.json.next" "$HNC_DIR/data/rules.json" || exit 1
echo wlan2`)
				} else {
					writeFileT(t, path, next)
				}
				owner := filepath.Join(dir, "run", "tc_delay_5")
				writeFileT(t, owner, "new-owner\n")
				params := delayParams(delayTestMAC)
				params["enabled"] = "true"
				res := dispatchAction(newServer(dir), action, params, false)
				log := aqCalls(t, dir)
				if res.OK || strings.Contains(log, "tc ") || strings.Contains(log, "iptables ") || strings.Contains(log, "save ") {
					t.Errorf("动作越过设备规则变化 %+v %q", res, log)
				}
				if got, _ := os.ReadFile(owner); string(got) != "new-owner\n" {
					t.Error("覆盖接管者的收据")
				}
			})
		}
	}
}

func TestSQM620VerifiedDisable(t *testing.T) {
	for _, tc := range []struct{ name, remove string }{
		{"silent", "exit 0"},
		{"conflict", "echo LIMIT_VERIFY=verified;echo LIMIT_VERIFY=failed"},
		{"timeout", "exit 124"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := delayTestEnv(t, `"sqm_enabled":true`, `case "$1:$4" in
set_sqm:off) echo SQM_APPLY_MODE=off ;;
set_sqm:on) echo SQM_APPLY_MODE=on;echo SQM_QDISC=cake;echo SQM_QDISC_UP=cake ;;
remove:*) `+tc.remove+` ;;
esac`)
			res := actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "false"})
			log := aqCalls(t, dir)
			if res.OK || res.stepState("rollback") != actionStepCompensated || !strings.Contains(log, "tc set_sqm wlan2 5 on") || strings.Contains(log, "iptables unmark") || strings.Contains(log, "save ") {
				t.Errorf("撤销未核实，仍清理设备标记或遗漏恢复 %+v %q", res, log)
			}
		})
	}
}

func TestSQM620MissingFinalProof(t *testing.T) {
	for _, tc := range []struct{ name, enable string }{
		{"timeout", "exit 124"},
		{"no_mode", "echo SQM_QDISC=cake"},
		{"duplicate_queue", "echo SQM_APPLY_MODE=on; echo SQM_QDISC=cake; echo SQM_QDISC=fq; echo SQM_QDISC_UP=fq"},
		{"duplicate_mode", "echo SQM_APPLY_MODE=; echo SQM_APPLY_MODE=on;echo SQM_QDISC=cake; echo SQM_QDISC_UP=cake"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := delayTestEnv(t, `"limit_enabled":true`, `if [ "$4" = off ]; then echo SQM_APPLY_MODE=off;exit 0; fi
`+tc.enable)
			res := actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "true"})
			log := aqCalls(t, dir)
			if res.OK || res.stepState("rollback") != actionStepCompensated || !strings.Contains(log, "tc set_sqm wlan2 5 off") || strings.Contains(log, "save ") {
				t.Errorf("首次回执缺失或冲突时未恢复原配置 %+v %q", res, log)
			}
		})
	}
}

func TestSQM620DirectionalReceipt(t *testing.T) {
	for _, tc := range []struct{ name, mode, reply string }{
		{"missing_up", "on", "echo SQM_QDISC=cake"},
		{"duplicate_up", "on", "echo SQM_QDISC=cake; echo SQM_QDISC_UP=fq; echo SQM_QDISC_UP=sfq"},
		{"unknown_up", "on", "echo SQM_QDISC=cake; echo SQM_QDISC_UP=unknown"},
		{"conflicting_up", "egress_only", "echo SQM_QDISC=cake; echo SQM_QDISC_UP=sfq"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := delayTestEnv(t, `"limit_enabled":true`, `if [ "$4" = off ]; then echo SQM_APPLY_MODE=off; exit 0; fi
echo SQM_APPLY_MODE=`+tc.mode+"\n"+tc.reply)
			res := actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "true"})
			if res.OK || res.stepState("rollback") != actionStepCompensated || strings.Contains(aqCalls(t, dir), "save ") {
				t.Fatalf("未得到明确的上下行回执，错误接受 SQM %+v", res)
			}
		})
	}
}

func TestSQM620DirectionalFallback(t *testing.T) {
	dir := delayHTTPEnv(t)
	p := map[string]string{"mac": delayTestMAC, "enabled": "true"}
	mustOK(t, actionDelayClear(dir, p), "清除初始弱网")
	writeFileT(t, filepath.Join(dir, "tc-ifb0.reject-cake"), "")
	res := actionDeviceSQMSet(dir, p)
	if !res.OK || res.Status != actionStatusVerified || res.stepState("up") != actionStepVerified ||
		!strings.Contains(res.Detail, "qdisc=cake") || !strings.Contains(res.Detail, "uplink=fq_codel") ||
		!strings.HasPrefix(delayRead(t, dir, "tc-wlan2.leaf"), "cake") || !strings.HasPrefix(delayRead(t, dir, "tc-ifb0.leaf"), "fq_codel") {
		t.Fatalf("下行 CAKE 与上行 fq_codel 的双向回执不符 %+v", res)
	}
}

func TestDelayUnmarkRechecks620(t *testing.T) {
	for _, tc := range []struct{ name, rules string }{
		{"same_owner", `{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5}}}`},
		{"blocked", `{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5}},"blacklist":["AA:BB:CC:00:00:05"]}`},
		{"new_qos", `{"devices":{"aa:bb:cc:00:00:05":{"mark_id":5,"app_qos":true}}}`},
		{"new_owner", `{"devices":{"aa:bb:cc:00:00:06":{"mark_id":5}}}`},
		{"corrupt", `{"devices":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := delayTestEnv(t, `"limit_enabled":false`, "exit 1")
			d, res := startDelayChange(dir, delayTestMAC)
			if d == nil || d.detectIface().Error != "" {
				t.Fatalf("初始化失败 %+v", res)
			}
			d.ip = "192.168.43.5"
			writeFileT(t, filepath.Join(dir, "data", "rules.json"), tc.rules)
			writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"aa:bb:cc:00:00:06":{"ip":"192.168.43.5","iface":"wlan2","online":true}}`)
			err := d.iptables("unmark")
			log := aqCalls(t, dir)
			if tc.name == "same_owner" {
				if err != nil || !strings.Contains(log, "iptables unmark - "+delayTestMAC+" 5") || strings.Contains(log, "192.168.43.5") {
					t.Fatalf("使用已换主的旧租约 %v %q", err, log)
				}
			} else if err == nil || strings.Contains(log, "iptables ") || d.unmarked {
				t.Fatalf("标记归属不可证，仍然发出变更 %v %q", err, log)
			}
		})
	}
}

func TestDelayNewBlacklistDuringRemove620(t *testing.T) {
	for _, action := range []string{"rule_sqm", "delay_clear"} {
		t.Run(action, func(t *testing.T) {
			fields := `"sqm_enabled":true`
			if action == "delay_clear" {
				fields = `"delay_enabled":true,"delay_ms":20`
			}
			dir := delayTestEnv(t, fields, `case "$1" in
    remove)
        mv "$HNC_DIR/data/next" "$HNC_DIR/data/rules.json" || exit 1
        echo LIMIT_VERIFY=verified ;;
    set_sqm) echo SQM_APPLY_MODE="$4"; if [ "$4" = on ]; then echo SQM_QDISC=fq; echo SQM_QDISC_UP=fq; fi ;;
    set_delay) echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified ;;
    *) exit 1 ;;
esac`)
			writeFileT(t, filepath.Join(dir, "data", "next"), `{"devices":{"`+delayTestMAC+`":{"mark_id":5,`+fields+`}},"blacklist":["`+delayTestMAC+`"]}`)
			res := dispatchAction(newServer(dir), action, map[string]string{"mac": delayTestMAC, "enabled": "false"}, false)
			log := aqCalls(t, dir)
			if !strings.Contains(log, "tc remove ") || strings.Contains(log, "iptables unmark") || strings.Contains(log, "mark_id 0") {
				t.Fatalf("操作中新增黑名单却释放标记 %+v log=%q", res, log)
			}
		})
	}
}
