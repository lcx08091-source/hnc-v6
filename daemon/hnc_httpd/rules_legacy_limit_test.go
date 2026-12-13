package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// 与 ./test/unit/test_v540_dataplane.sh 使用相同的显式关闭和缺省旧规则。
func TestLegacyLimitsShareReadModel(t *testing.T) {
	const disabled = "aa:bb:cc:dd:ee:05"
	const active = "aa:bb:cc:dd:ee:06"
	const pending = "aa:bb:cc:dd:ee:07"
	const raw = `{
   "devices": {
     "aa:bb:cc:dd:ee:05":{"mark_id":5,"ip":"192.168.43.55","down_mbps":27,"limit_enabled":false},
     "aa:bb:cc:dd:ee:06":{"mark_id":6,"ip":"192.168.43.56","down_mbps":8,"other":"keep"},
     "aa:bb:cc:dd:ee:07":{"mark_id":"7","up_mbps":"2","limit_pending_sync":true}
   }
 }`
	d := t.TempDir()
	path := rulesFilePath(d)
	writeFileT(t, path, raw)
	check := func(v any) {
		t.Helper()
		root := v.(map[string]any)
		devs := root["devices"].(map[string]any)
		a, b, c := devs[disabled].(map[string]any), devs[active].(map[string]any), devs[pending].(map[string]any)
		if a["limit_enabled"] != false || b["limit_enabled"] != true || c["limit_enabled"] != true || c["limit_pending_sync"] != true || b["other"] != "keep" {
			t.Errorf("旧规则启用判定不一致 %+v", devs)
		}
	}
	rs := &rulesStoreEngine{}
	root, err := rs.ReadAll(d)
	if err != nil {
		t.Fatal(err)
	}
	check(root)
	for _, cache := range []*jsonFileCache{nil, newJSONFileCache()} {
		obj, err := cache.read(path)
		if err != nil {
			t.Fatal(err)
		}
		check(obj)
	}
	state, err := readRuleStates(d)
	if err != nil || !state[active].limit || state[disabled].limit {
		t.Errorf("设备合并的判断不一致 %+v %v", state, err)
	}
	obs, _, ok := readPolicyRules(d)
	if !ok || obs[active].Rule.DownKbit != 8000 || obs[disabled].Rule.DownKbit != 0 || !obs[pending].Pending || obs[pending].Rule.UpKbit != 2000 {
		t.Errorf("手动基线误判 %+v", obs)
	}
	f := newEvidenceFixture()
	f.rules = raw
	specs, _ := dpLoadControlledSpecs(f.env)
	if len(specs) != 2 || specs[0].mac != active || !specs[0].limitEnabled || specs[0].downMbps != 8 || !specs[1].pendingSync {
		t.Errorf("核验目标不一致 %+v", specs)
	}
	if _, err := validateBackupBundle(backupRuleBundle(t, raw, "")); err != nil {
		t.Errorf("备份未能往返 %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != raw {
		t.Fatal("读取时不应改写磁盘")
	}
	if err := rs.SetTop(d, "hotspot_ssid", "keep"); err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &saved); err != nil {
		t.Fatal(err)
	}
	check(saved)
}

func TestLegacyLimitsRejectAmbiguousActivation(t *testing.T) {
	for _, item := range []string{
		`"mark_id":0,"down_mbps":1`, `"mark_id":100,"down_mbps":1`, `"mark_id":1.1,"down_mbps":1`,
		`"mark_id":5,"down_mbps":"NaN"`, `"mark_id":5,"down_mbps":0.001`, `"mark_id":5,"down_mbps":1,"up_mbps":-1`,
		`"mark_id":5,"down_mbps":1,"limit_enabled":null`, `"mark_id":5,"up_mbps":0`, `"down_mbps":42`,
	} {
		raw := policyBackupRules(item)
		root, err := decodeRulesBytes([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if anyToRuleBool(root["devices"].(map[string]any)[tMAC].(map[string]any)["limit_enabled"]) {
			t.Error("无效旧规则启用了限速", item)
		}
	}
	d := t.TempDir()
	unrelated := filepath.Join(d, "source", "rules.json")
	writeFileT(t, unrelated, policyBackupRules(`"mark_id":5,"down_mbps":27`))
	obj, err := newJSONFileCache().read(unrelated)
	if err != nil {
		t.Fatal(err)
	}
	if obj.(map[string]any)["devices"].(map[string]any)[tMAC].(map[string]any)["limit_enabled"] != nil {
		t.Fatal("改写了非 data/rules.json 文件视图")
	}
}
