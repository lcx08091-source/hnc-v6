package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const delayTestMAC = "aa:bb:cc:00:00:05"

func TestLimitScriptBusy(t *testing.T) {
	for _, out := range []string{"tc set_limit failed (rc=12)", "tc remove failed (mid=5 rc=12)", "TC_ACTION_BUSY=1"} {
		r := limitScriptFailure(1, out, nil)
		if r.Error != "tc_busy" || actionHTTPStatus(r) != http.StatusConflict {
			t.Fatalf("%q: %+v", out, r)
		}
	}
	if r := limitScriptFailure(1, "tc set_limit failed (rc=124)", nil); r.Error != "apply failed" {
		t.Fatalf("timeout: %+v", r)
	}
}

func delayParams(mac string) map[string]string {
	return map[string]string{"mac": mac, "delay_ms": "0", "jitter_ms": "15", "loss_pct": "1.5"}
}

// 在临时目录记录完整设备动作，绝不调用真实 tc、iptables 或 IPC。
func delayTestEnv(t *testing.T, fields, tcBody string) string {
	t.Helper()
	dir := aqFake(t, `{"devices":{"`+delayTestMAC+`":{"mark_id":5,`+fields+`}}}`)
	writeStub(t, dir, "device_detect.sh", "echo wlan2\n")
	writeStub(t, dir, "json_set.sh", `case "$3" in mark_id) echo 5 ;; limit_enabled) echo false ;; esac
`)
	writeStub(t, dir, "json_set_batch.sh", `echo "save $*" >> "$HNC_DIR/run/calls.log"`+"\n")
	writeStub(t, dir, "iptables_manager.sh", `echo "iptables $*" >> "$HNC_DIR/run/calls.log"`+"\n")
	writeStub(t, dir, "tc_manager.sh", `echo "tc $*" >> "$HNC_DIR/run/calls.log"`+"\n"+tcBody+"\n")
	writeStub(t, dir, "hnc_ipc", "#!"+testShellBin()+"\nexit 0\n")
	return dir
}

func TestDelayKeepsDeviceHTB(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":true,"down_mbps":4,"up_mbps":1`, `if [ "$4:$5:$6" = 0:0:0 ]; then echo DELAY_APPLY_MODE=none; else echo DELAY_APPLY_MODE=full; fi
echo DELAY_VERIFY=verified`)
	p := delayParams(delayTestMAC)
	mustOK(t, actionDelaySet(dir, p), "启用抖动和丢包")
	p["jitter_ms"], p["loss_pct"] = "0", "0"
	mustOK(t, actionDelaySet(dir, p), "全零清除弱网")
	log := aqCalls(t, dir)
	for _, want := range []string{"tc set_delay wlan2 5 0 15 1.5  strict", "tc set_delay wlan2 5 0 0 0", "delay_enabled true", "delay_enabled false"} {
		if !strings.Contains(log, want) {
			t.Fatalf("缺少 %q，实际调用 %s", want, log)
		}
	}
	if strings.Contains(log, "remove") || strings.Contains(log, "unmark") || strings.Contains(log, "set_limit") {
		t.Fatalf("弱网操作误动了已有整机限速 %s", log)
	}
}

func TestDelayAppLimitsConflict(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":true`, "exit 0")
	writeFileT(t, filepath.Join(dir, "data", "app_limits.flat"), delayTestMAC+" video 2\n")
	resp := actionDelaySet(dir, delayParams(delayTestMAC))
	if resp.OK || resp.Error != "conflict" || actionHTTPStatus(resp) != http.StatusConflict || aqCalls(t, dir) != "" {
		t.Fatalf("单应用限速启用时不应下发弱网 %+v", resp)
	}
	for _, rule := range []string{`"jitter_ms":15`, `"loss_pct":"0.5"`} {
		dir = delayTestEnv(t, rule, "exit 0")
		p := map[string]string{"mac": delayTestMAC, "app_id": "video", "down_mbps": "1"}
		if r := actionAppLimitSet(dir, p); r.OK || r.Error != "conflict" {
			t.Fatalf("已有 %s 时不应加单应用限速 %+v", rule, r)
		}
		if _, err := os.Stat(filepath.Join(dir, appLimitsJSONRelPath)); !os.IsNotExist(err) {
			t.Fatal("冲突请求不应写入单应用限速")
		}
		p["down_mbps"] = "0"
		mustOK(t, actionAppLimitSet(dir, p), "清除请求不应被互斥条件拦截")
	}
}

func TestDelayFailureKeepsRules(t *testing.T) {
	for _, tc := range []struct {
		name, fields, script, want string
		clear                      bool
	}{
		{"busy", `"limit_enabled":true`, "exit 12", "tc_busy", false},
		{"child", `"limit_enabled":true`, "echo DELAY_APPLY_MODE=conflict; exit 13", "conflict", false},
		{"unsupported", `"limit_enabled":true`, "exit 66", "unsupported", false},
		{"remove", `"loss_pct":1`, "exit 12", "tc_busy", true},
		{"removeFail", `"loss_pct":1`, "exit 1", "netem clear failed", true},
		{"clearLeaf", `"jitter_ms":2,"limit_enabled":true`, "exit 12", "tc_busy", true},
		{"reset", `"loss_pct":1,"sqm_enabled":true`, `if [ "$1" = set_limit ]; then exit 12; fi
echo DELAY_APPLY_MODE=none
echo DELAY_VERIFY=verified`, "tc_busy", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := delayTestEnv(t, tc.fields, tc.script)
			p := delayParams(delayTestMAC)
			var r actionResp
			if tc.clear {
				r = actionDelayClear(dir, p)
			} else {
				r = actionDelaySet(dir, p)
			}
			if r.OK || r.Error != tc.want || r.Detail == "" {
				t.Fatalf("未正确反映失败 %+v", r)
			}
			if r.Error == "tc_busy" && actionHTTPStatus(r) != http.StatusConflict {
				t.Fatalf("锁竞争应允许重试 %+v", r)
			}
			if log := aqCalls(t, dir); strings.Contains(log, "save ") || strings.Contains(log, "unmark") {
				t.Fatalf("操作失败后误清除了原规则 %s", log)
			}
		})
	}
}

func TestDelayNativeReplay(t *testing.T) {
	dir := delayTestEnv(t, `"delay_enabled":true,"jitter_ms":20,"loss_pct":"0.25"`, "echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified")
	if err := replayNativeDelay(dir, []string{"wlan2"}, delayTestMAC, "", 5); err != nil {
		t.Fatal(err)
	}
	if log := aqCalls(t, dir); log != "tc set_delay wlan2 5 0 20 0.25  strict\n" {
		t.Fatalf("原生恢复未正确重放弱网 %q", log)
	}
	writeStub(t, dir, "tc_manager.sh", "exit 12\n")
	if err := replayNativeDelay(dir, []string{"wlan2"}, delayTestMAC, "", 5); err == nil {
		t.Fatal("恢复时丢失锁竞争错误")
	}
	if err := replayNativeDelay(dir, nil, delayTestMAC, "", 5); err == nil {
		t.Fatal("无热点时不能报告已重放")
	}
}

func TestDelaySimConflictBothWays(t *testing.T) {
	s, marker := simTestEnv(t)
	mustOK(t, dispatchAction(s, "sim_set", map[string]string{"enabled": "true"}, false), "sim_set")
	mac := simAddOne(t, s, map[string]string{"type": "phone", "app": "douyin"})
	p := delayParams(mac)
	a := map[string]string{"mac": mac, "app_id": "video", "down_mbps": "3"}
	mustOK(t, dispatchAction(s, "delay_set", p, false), "delay_set")
	if r := dispatchAction(s, "app_limit_set", a, false); r.OK || r.Error != "conflict" {
		t.Fatalf("模拟设备未拒绝单应用限速 %+v", r)
	}
	mustOK(t, dispatchAction(s, "delay_clear", p, false), "delay_clear")
	mustOK(t, dispatchAction(s, "app_limit_set", a, false), "app_limit_set")
	if r := dispatchAction(s, "delay_set", p, false); r.OK || r.Error != "conflict" || execLog(marker) != "" {
		t.Fatalf("模拟设备未拒绝弱网或执行了真实脚本 %+v", r)
	}
}
