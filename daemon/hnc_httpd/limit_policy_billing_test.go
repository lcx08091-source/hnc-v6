package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBillingFileMissingThenRestored(t *testing.T) {
	for _, name := range []string{"rules.json", "phone_usage_config.json"} {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/restart=%t", name, restart), func(t *testing.T) {
				f := newFixture(t)
				if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "1", "action": "block"}); !r.OK {
					t.Fatal(r)
				}
				path := filepath.Join(f.dir, "data", name)
				writeFileT(t, path, `{"billing_day":15,"devices":{},"blacklist":[]}`)
				gqFeed(f, tMAC, 0, 2*bytesPerGB, at(28, 21, 50))
				if !f.rules[tMAC].Blocked {
					t.Fatal("达到配额后应已封锁")
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if restart {
					f.newCtl()
				}
				f.c.tick(at(28, 21, 52))
				s := &server{hncDir: f.dir, limitCtl: f.c}
				rec := httptest.NewRecorder()
				s.apiUsageMonth(rec, httptest.NewRequest(http.MethodGet, "/api/usage_month", nil))
				if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "billing_unavailable") {
					t.Errorf("计费源丢失时误报月用量正常 %d %s", rec.Code, rec.Body.String())
				}
				if name == "rules.json" {
					writeFileT(t, path, fmt.Sprintf(`{"billing_day":15,"devices":{},"blacklist":["%s"]}`, tMAC))
				} else {
					writeFileT(t, path, `{"billing_day":15}`)
				}
				f.c.tick(at(28, 21, 53))
				_, q := hnc04View(t, f.c, tMAC)
				if q["used_month"] != uint64(2*bytesPerGB) || q["state"] != "exceeded" || !f.rules[tMAC].Blocked {
					t.Fatalf("暂时丢失配置导致配额被重置，used_month=%v, blocked=%v, state=%v", q["used_month"], f.rules[tMAC].Blocked, q["state"])
				}
				if r := actionPhoneUsageSetAt(f.dir, map[string]string{"billing_day": "1"}, at(28, 21, 54)); !r.OK {
					t.Fatal(r)
				}
				f.c.tick(at(28, 21, 55))
				if f.c.readBillingDay() != 1 || f.c.viewIssue != "" {
					t.Fatal("用户明确修改结算日为 1 时必须允许切换")
				}
			})
		}
	}
}

func TestBillingFirstInstallDefaultsAndLegacy(t *testing.T) {
	d := t.TempDir()
	c := newLimitCtl(d, nil)
	if c.readBillingDay() != 1 {
		t.Fatal("首次安装缺规则和套餐文件时应保留默认结算日")
	}
	writeFileT(t, rulesFilePath(d), `{"billing_day":"15"}`)
	if c.readBillingDay() != 15 {
		t.Fatal("旧规则结算日应兼容数字字符串")
	}
	if r := actionPhoneUsageSetAt(d, map[string]string{"warn_percent": "50"}, at(28, 21, 54)); !r.OK {
		t.Fatal(r)
	}
	if c.readBillingDay() != 15 {
		t.Fatal("只修改预警不应覆盖旧规则的结算日")
	}
}

func TestBillingRejectsInvalidBackupBeforeWriting(t *testing.T) {
	for _, row := range []struct {
		name string
		raw  string
	}{
		{"phone_usage_config.json", `{"billing_day":0}`},
		{"phone_usage_config.json", `{"billing_day":29}`},
		{"phone_usage_config.json", `{"billing_day":2.5}`},
		{"phone_usage_config.json", `{"billing_day":15,"warn_percent":"bad"}`},
		{"phone_usage_config.json", `{"billing_day":15,"plan_gb":{"1":-1}}`},
		{"rules.json", `{"billing_day":0}`},
		{"rules.json", `{"billing_day":32}`},
		{"rules.json", `{"billing_day":null}`},
		{"rules.json", `{"devices":null}`},
	} {
		t.Run(row.name+row.raw, func(t *testing.T) {
			f := policyNight(t, true)
			path := filepath.Join(f.dir, "data", row.name)
			old, _ := os.ReadFile(path)
			b := V6BackupBundle{SchemaVersion: v6BackupSchemaVersion, Files: map[string]json.RawMessage{row.name: json.RawMessage(row.raw)}}
			b.SHA256, b.FileSHA256 = computeBackupManifestSHA256(map[string][]byte{row.name: []byte(row.raw)})
			if _, err := RestoreBackupBundle(f.dir, b); err == nil || !strings.Contains(err.Error(), row.name) {
				t.Fatalf("应在事务开始前拒绝错误配置，实际 %v", err)
			}
			if after, _ := os.ReadFile(path); string(after) != string(old) {
				t.Fatal("失败后原配置被改写")
			}
			f.tickExpect(at(28, 22, 1), 1, "拒绝不合法配置后仍能按时段限速")
		})
	}
}

func TestBillingConfigPatchPreservesStoredFields(t *testing.T) {
	f := newFixture(t)
	p := puConfigPath(f.dir)
	raw := `{"billing_day":15,"plan_gb":{"1":9},"warn_percent":"bad"}`
	writeFileT(t, p, raw)
	if r := actionPhoneUsageSetAt(f.dir, map[string]string{"warn_percent": "20"}, at(28, 21, 59)); r.OK {
		t.Error("损坏配置不应被静默覆盖")
	}
	if b, _ := os.ReadFile(p); string(b) != raw {
		t.Fatal("修改预警导致原有计费日或套餐值丢失", string(b))
	}
	raw = `{"billing_day":15,"plan_gb":{"1":9},"warn_percent":50,"future_field":{"extra":"keep"}}`
	writeFileT(t, p, raw)
	if r := actionPhoneUsageSetAt(f.dir, map[string]string{"warn_percent": "20"}, at(28, 21, 59)); !r.OK {
		t.Fatal(r)
	}
	c := puLoadConfig(f.dir)
	if c.BillingDay != 15 || c.PlanGB["1"] != 9 || c.WarnPercent != 20 {
		t.Fatalf("局部修改覆盖其他字段 %+v", c)
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "keep") {
		t.Fatal("未知扩展丢失", string(b))
	}
}
