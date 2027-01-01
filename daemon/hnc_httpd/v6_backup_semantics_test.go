package main

import "testing"

// 多处同时损坏时，保持原来的首个报错。旧文件名也应指向实际恢复的配置。
func TestBackupValidationOrder(t *testing.T) {
	for _, tc := range []struct{ name, raw, want string }{
		{"rules.json", `{"devices":{"bad":null},"quic_block":0}`, "rules.json: invalid devices or access lists"},
		{"rules.json", `{"blacklist":{},"whitelist_mode":true}`, "rules.json: invalid devices or access lists"},
		{"rules.json", `{"whitelist":null,"billing_day":0}`, "rules.json: invalid devices or access lists"},
		{"rules.json", `{"quic_block":0,"whitelist_mode":0}`, "rules.json: invalid quic_block"},
		{"rules.json", `{"billing_day":0,"devices":{"bad":{}}}`, "rules.json: invalid billing_day"},
		{"rules.json", `{"devices":{"AA:BB:CC:DD:EE:FF":{"down_mbps":"bad"}},"blacklist":[1]}`, "rules.json: aa:bb:cc:dd:ee:ff: invalid down_mbps"},
		{"rules.json", `{"blacklist":[1],"whitelist":[1]}`, "rules.json: invalid mac in blacklist"},
		{"v6_self_firewall.json", `null`, "self_firewall.json: root must be a JSON object"},
		{"v6_self_firewall.json", `{"uid_rules":[{"uid":1,"mode":"bad"}]}`, "self_firewall.json: invalid or duplicate uid_rules"},
		{"leakguard_config.json", `{"config":{"capacity":100,"ignore_rules":false,"undo_stack":false}}`, "leakguard_config.json: ignore_rules must be an array or object"},
		{"leakguard_config.json", `{"undo_stack":[{},{},{},{},{},{},{},{},{},{},{}],"config":{"capacity":100,"ignore_rules":false}}`, "leakguard_config.json: undo_stack exceeds 10 limit (got 11)"},
	} {
		if err := validateBackupFileSemantics(tc.name, []byte(tc.raw)); err == nil || err.Error() != tc.want {
			t.Errorf("%s %s: got %v, want %s", tc.name, tc.raw, err, tc.want)
		}
	}
	if err := validateBackupFileSemantics("rules.json", []byte(`{"whitelist_mode":true,"billing_day":0}`)); err != errEmptyWhitelist {
		t.Errorf("empty whitelist: got %v, want errEmptyWhitelist", err)
	}
}
