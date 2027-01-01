package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func backupRuleBundle(t *testing.T, rules, apps string) V6BackupBundle {
	t.Helper()
	files := map[string][]byte{}
	b := V6BackupBundle{SchemaVersion: v6BackupSchemaVersion, Files: map[string]json.RawMessage{}}
	for name, s := range map[string]string{"rules.json": rules, "app_limits.json": apps} {
		if s == "" {
			continue
		}
		data, err := canonicalCompactJSON([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = data
		b.Files[name] = data
		b.FileCount++
	}
	b.SHA256, b.FileSHA256 = computeBackupManifestSHA256(files)
	return b
}

func policyBackupRules(fields string) string {
	return `{"devices":{"` + tMAC + `":{` + fields + `}},"blacklist":[]}`
}

func TestBackupRejectsInvalidLimitMarkers(t *testing.T) {
	for _, field := range []string{
		`"limit_enabled":true,"down_mbps":1,"up_mbps":1,"limit_target_up_mbps":2`,
		`"limit_enabled":true,"down_mbps":"bad","up_mbps":1`,
		`"limit_enabled":true,"down_mbps":1,"limit_pending_sync":"unconfirmed"`,
		`"limit_enabled":true,"down_mbps":-1`,
		`"limit_enabled":true,"down_mbps":1,"limit_target_up_mbps":10485.761`,
		`"limit_enabled":true,"down_mbps":1,"limit_target_up_mbps":0.0005`,
		`"limit_enabled":false,"limit_target_up_mbps":1`,
		`"delay_enabled":true,"loss_pct":101`,
	} {
		if _, err := validateBackupBundle(backupRuleBundle(t, policyBackupRules(field), "")); err == nil {
			t.Errorf("错误配置被接受 %s", field)
		}
	}
}

func TestBackupChecksFinalQueueOwners(t *testing.T) {
	apps := `{"version":1,"items":[{"mac":"` + tMAC + `","app_id":"video","down_mbps":1.5}]}`
	for _, field := range []string{`"sqm_enabled":true`, `"delay_ms":50`, `"jitter_ms":100`, `"loss_pct":1`} {
		for _, mode := range []string{"both", "local_apps", "local_rules", "app_qos", "delay_sqm", "clear", "inactive"} {
			t.Run(field+mode, func(t *testing.T) {
				f := newFixture(t)
				target, app := policyBackupRules(field), apps
				wantOK := false
				switch mode {
				case "local_apps":
					writeFileT(t, filepath.Join(f.dir, "data", "app_limits.json"), apps)
					app = ""
				case "local_rules":
					writeFileT(t, filepath.Join(f.dir, "data", "rules.json"), target)
					target = ""
				case "app_qos":
					target = policyBackupRules(field + `,"app_qos":true`)
					app = ""
				case "delay_sqm":
					target = policyBackupRules(`"sqm_enabled":true,"delay_enabled":true,"delay_ms":50`)
					app = ""
					wantOK = true
				case "clear":
					app = `{"version":1,"items":[]}`
					wantOK = true
				case "inactive":
					target = policyBackupRules(`"delay_enabled":false,"delay_ms":50,"sqm_enabled":false`)
					wantOK = true
				}
				_, err := RestoreBackupBundle(f.dir, backupRuleBundle(t, target, app))
				if (err == nil) != wantOK {
					t.Fatalf("冲突校验不符 wantOK=%v err=%v", wantOK, err)
				}
			})
		}
	}
}

func TestBackupRejectsConflictingQueueExport(t *testing.T) {
	f := newFixture(t)
	writeFileT(t, rulesFilePath(f.dir), policyBackupRules(`"sqm_enabled":true`))
	app := filepath.Join(f.dir, "data", "app_limits.json")
	writeFileT(t, app, `{"version":1,"items":[{"mac":"`+tMAC+`","app_id":"video","down_mbps":1.5}]}`)
	if b, err := ExportBackupBundle(f.dir); err == nil || len(b.Files) != 0 {
		t.Fatal("冲突的队列被导出")
	}
	writeFileT(t, app, `{"version":1,"items":[]}`)
	b := policyBundle(t, f.dir)
	if _, err := RestoreBackupBundle(newFixture(t).dir, b); err != nil {
		t.Fatal(err)
	}
}

func TestBackupManualPendingUploadSurvivesRoundTrip(t *testing.T) {
	f := newFixture(t)
	raw := policyBackupRules(`"limit_enabled":true,"down_mbps":"1.25","up_mbps":0,"limit_pending_sync":true,"limit_target_up_mbps":0.5`)
	writeFileT(t, filepath.Join(f.dir, "data", "rules.json"), raw)
	dst := t.TempDir()
	if _, err := RestoreBackupBundle(dst, policyBundle(t, f.dir)); err != nil {
		t.Fatal(err)
	}
	obs, _, ok := readPolicyRules(dst)
	if !ok || !obs[tMAC].Pending || obs[tMAC].TargetUpKbit != 500 || obs[tMAC].Rule.UpKbit != 0 || obs[tMAC].Rule.DownKbit != 1250 {
		t.Fatalf("待补挂目标丢失 %+v", obs)
	}
}

func TestBackupWarnsOnPostCommitSyncFailure(t *testing.T) {
	dst := newFixture(t)
	script := filepath.Join(dst.dir, "bin", "webui_guard.sh")
	writeFileT(t, script, "exit 7\n")
	if err := os.Chmod(script, 0700); err != nil {
		t.Fatal(err)
	}
	result := policyBackupPost(t, newServer(dst.dir), transactionBundle(t))
	warnings, ok := result["warnings"].([]any)
	if result["ok"] != true || result["status"] != "partial" || !strings.Contains(asString(result["detail"]), "未同步") || !ok || len(warnings) == 0 || !strings.Contains(asString(warnings[0]), "webui_guard.sh") {
		t.Fatalf("文件已恢复但脚本失败，必须显式提示 %+v", result)
	}
}

func TestBackupManualRateAndPolicyBounds(t *testing.T) {
	// 手动速率安全上限为 maxRateKbit（历史上按 1024 计算），与配额 API
	// 文档中的 10000 Mbps 不同。旧手动值及已保存的历史策略应能恢复。
	for _, field := range []string{`"limit_enabled":true,"down_mbps":1,"limit_target_up_mbps":10001`, `"limit_enabled":true,"down_mbps":10485.76`} {
		if _, err := validateBackupBundle(backupRuleBundle(t, policyBackupRules(field), "")); err != nil {
			t.Errorf("不应拒绝合法原手动速率 %s %v", field, err)
		}
	}
	f := newFixture(t)
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "throttle_mbps": "10001"}); r.OK {
		t.Error("新配额超过文档上限")
	}
	if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"00:00","end":"02:00","up_mbps":10001}]`}); r.OK {
		t.Error("新时段超过文档上限")
	}
	legacy := `{"version":1,"devices":{"` + tMAC + `":{"quota":{"daily_gb":1,"action":"throttle","throttle_mbps":10001},"schedule":[{"start":"00:00","end":"02:00","up_mbps":10001}]}}}`
	if err := validateBackupFileSemantics("limit_policies.json", []byte(legacy)); err != nil {
		t.Fatal("不得丢弃历史有效策略", err)
	}
}
