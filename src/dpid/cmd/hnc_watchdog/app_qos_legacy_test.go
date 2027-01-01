package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacyAppQoSFlags(t *testing.T) {
	for _, flag := range []string{"true", `"true"`, `"yes"`, `" YES "`, `"on"`, "1", `"1"`, "false", `"off"`, `"no"`, "0"} {
		for _, mixed := range []bool{false, true} {
			raw := fmt.Sprintf(`{"devices":{"02:12:20:30:40:50":{"mark_id":5,"app_qos":%s},"02:12:20:30:40:52":{"mark_id":6,"app_qos":%t}}}`, flag, mixed)
			plan, _, _ := decodeAppQosRules([]byte(raw)).plan(nil, "wlan2", nowFn().Unix(), true)
			want := flag != "false" && flag != `"off"` && flag != `"no"` && flag != "0"
			if strings.Contains(plan, "dev 5 ") != want || strings.Contains(plan, "dev 6 ") != mixed {
				t.Errorf("%s 计划 %s", raw, plan)
			}
		}
	}
}

func TestAppQoSPlanAllOwnedDownstreams(t *testing.T) {
	w := withQosWorld(t)
	w.state.iface = "wlan2"
	const m = "02:12:20:30:40:50"
	put := func(dir, name, content string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); e != nil {
			t.Fatal(e)
		}
	}
	run := func(want string, fail bool) {
		t.Helper()
		want += "ip 1 1.1.1.1\nip 3 3.3.3.3\nip 1 240e::1\n"
		err := appApplyOnce(filepath.Join(w.bin, "apply_app_limits.sh"))
		if (err != nil) != fail {
			t.Fatalf("执行结果 %v, 预期失败=%v", err, fail)
		}
		plan, pe := os.ReadFile(filepath.Join(w.run, "app_qos.plan"))
		if pe != nil || string(plan) != want {
			t.Fatalf("计划不符 %q, 读取错误 %v, 预期 %q", plan, pe, want)
		}
	}
	put(w.data, "rules.json", fmt.Sprintf("{\"devices\":{\"%s\":{\"mark_id\":5,\"app_qos\":true}}}", m))
	put(w.data, "devices.json", fmt.Sprintf("{\"%s\":{\"ip\":\"192.168.43.55\",\"online\":true,\"iface\":\"wlan3\",\"last_seen\":%d}}", m, nowFn().Unix()))
	const both = "iface wlan2 5\ndev 5 " + m + "\niface wlan3 6\ndev 5 " + m + " 192.168.43.55\n"
	put(w.run, "app_limits.targets", "wlan2 5 active\nwlan3 6 active\n")
	run(both, false)
	for _, weights := range []string{"50 35 15", "60 28 12", "70 20 10"} {
		put(w.run, "app_qos.profile", "iface wlan2 5\niface wlan3 6\nratios "+weights+"\n")
		run(both+"ratios "+weights+"\n", false)
	}
	for _, bad := range []string{"iface wlan2 5\nratios 70 35 10\n", "iface wlan2 5\niface wlan3 5\nratios 70 20 10\n", "iface wlan2 5\niface wlan2 6\nratios 70 20 10\n"} {
		put(w.run, "app_qos.profile", bad)
		run(both+"ratios 70 20 10\n", true)
	}
	w.state.iface = "wlan3"
	put(w.run, "app_qos.profile", "iface wlan3 6\nratios 60 28 12\n")
	run("iface wlan3 6\ndev 5 "+m+" 192.168.43.55\nratios 60 28 12\n", false)
}
