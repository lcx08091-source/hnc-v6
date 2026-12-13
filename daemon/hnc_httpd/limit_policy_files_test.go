package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyValidationConsistentWithSavedGoal(t *testing.T) {
	f := newFixture(t)
	for _, p := range []map[string]string{
		{"mac": tMAC, "daily_gb": "0.00000000001"},
		{"mac": tMAC, "monthly_gb": "0.00000000001"},
	} {
		if r := f.c.actionQuotaSet(p); r.OK {
			t.Errorf("不足 1 字节的配额会被错误当成未设置 %+v", p)
		}
	}
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"00:00","end":"01:00"}] {}`}); r.OK {
		t.Fatal("不能忽略时段 JSON 之后的非法内容")
	}
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "throttle_mbps": "1.001"}); !r.OK {
		t.Fatal(r)
	}
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"00:00","end":"01:00","down_mbps":1.23456}]`}); !r.OK {
		t.Fatal(r)
	}
	f.newCtl()
	f.c.tick(at(28, 0, 1))
	_, q := hnc04View(t, f.c, tMAC)
	if q["throttle_up_mbps"] != 0.501 {
		t.Fatalf("保存的默认上行须对齐实际 kbit/s %+v", q)
	}
	if got := f.c.policies[tMAC].Schedule[0].DownMbps; got != 1.235 {
		t.Fatalf("速率未按 kbit/s 保存 %v", got)
	}
}

func TestPolicyBrokenFilesPauseUntilRepaired(t *testing.T) {
	for _, name := range []string{"limit_policies.json", "limit_ctl_state.json"} {
		for _, fault := range []string{"{", "null", `{"version":99,"devices":{}}`, `{"version":1,"devices":{"` + tMAC + `":null}}`} {
			t.Run(name+fault, func(t *testing.T) {
				f := policyNight(t, true)
				f.tickExpect(at(28, 22, 0), 1, "当前处于临时时段")
				path := filepath.Join(f.dir, "data", name)
				saved, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				writeFileT(t, path, fault)
				f.newCtl()
				f.tickExpect(at(29, 7, 0), 0, "配置损坏时保持已有规则")
				if b, err := os.ReadFile(path); err != nil || string(b) != fault {
					t.Fatalf("不能静默改写损坏文件 %q %v", b, err)
				}
				row := map[string]any{"mac": tMAC, "status": "allowed", "online": true}
				f.c.annotateDevices([]map[string]any{row})
				eff := row["effective"].(map[string]any)
				if eff["apply_state"] != "unavailable" || !strings.Contains(asString(eff["apply_error"]), name) {
					t.Fatalf("未提示具体故障文件 %+v", eff)
				}
				if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "2"}); r.OK {
					t.Fatalf("文件损坏时不能返回成功 %+v", r)
				}
				writeFileT(t, path, string(saved))
				f.tickExpect(at(29, 7, 1), 1, "修复文件后自动恢复")
				if got := f.rules[tMAC]; got != (limitRule{DownKbit: 10000, UpKbit: 5000}) {
					t.Fatalf("原手动基线丢失 %+v", got)
				}
			})
		}
	}
}

func TestPolicyImportRejectsInvalidDefinitions(t *testing.T) {
	for _, data := range []string{
		`{"version":2,"devices":{}}`,
		`{"version":1,"devices":{"ff:ff:ff:ff:ff:ff":{"quota":{"daily_gb":2,"action":"block"}}}}`,
		`{"version":1,"devices":{"` + tMAC + `":null}}`,
		`{"version":1,"devices":{"` + tMAC + `":{"schedule":[{"start":"23:00","end":"24:99"}]}}}`,
		`{"version":1,"devices":{"` + tMAC + `":{"quota":{"daily_gb":1,"action":"unknown"}}}}`,
		`{"version":1,"devices":{"` + tMAC + `":{"quota":{"daily_gb":1,"action":"throttle","throttle_mbps":0.001}}}}`,
	} {
		if !json.Valid([]byte(data)) {
			t.Fatal("bad fixture", data)
		}
		if err := validateBackupFileSemantics("limit_policies.json", []byte(data)); err == nil {
			t.Errorf("不应恢复 %s", data)
		}
	}
}
