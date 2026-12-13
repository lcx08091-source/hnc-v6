package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func policyBundle(t *testing.T, dir string) V6BackupBundle {
	t.Helper()
	b, err := ExportBackupBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Files["limit_ctl_state.json"]; ok {
		t.Fatal("备份不可迁移本机用量与调度状态")
	}
	return b
}

func policyBackupPost(t *testing.T, s *server, b V6BackupBundle) map[string]any {
	t.Helper()
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewReader(data))
	r.RemoteAddr = "127.0.0.1:1234"
	s.apiBackupPost(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("恢复失败 %d %s", w.Code, w.Body.String())
	}
	var result map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestPolicyBackupExportsManualRulesOnly(t *testing.T) {
	for _, mode := range []string{"schedule", "block", "manual_edit", "crash", "no_base"} {
		t.Run(mode, func(t *testing.T) {
			f := policyNight(t, true)
			expect := limitRule{DownKbit: 10000, UpKbit: 5000}
			if mode == "block" {
				if r := f.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": `[{"start":"22:00","end":"07:00","block":true}]`}); !r.OK {
					t.Fatal(r)
				}
			}
			if mode == "no_base" {
				f.rules[tMAC] = limitRule{}
				f.writeRules()
				f.c.tick(at(28, 21, 59))
				expect = limitRule{}
			}
			if mode == "crash" {
				apply := f.c.apply
				var marker []byte
				f.c.apply = func(mac string, from, to limitRule) applyResult {
					var err error
					marker, err = os.ReadFile(f.c.statePath())
					if err != nil {
						t.Fatal(err)
					}
					return apply(mac, from, to)
				}
				f.tickExpect(at(28, 22, 0), 1, "进入临时时段")
				writeFileT(t, f.c.statePath(), string(marker))
			} else {
				f.tickExpect(at(28, 22, 0), 1, "进入临时时段")
			}
			if mode == "manual_edit" {
				r := f.rules[tMAC]
				r.UpKbit = 3200
				r.Blocked = true
				f.rules[tMAC] = r
				f.writeRules()
				expect.UpKbit, expect.Blocked = 3200, true
			}
			raw := filepath.Join(f.dir, "data", "rules.json")
			var root map[string]any
			if err := readJSONInto(raw, &root); err != nil {
				t.Fatal(err)
			}
			root["hotspot_pass"] = "test-secret"
			root["other"] = json.Number("9007199254740995")
			if err := writeJSONAtomic(raw, root); err != nil {
				t.Fatal(err)
			}
			b := policyBundle(t, f.dir)
			cfg := string(b.Files["rules.json"])
			if strings.Contains(cfg, "test-secret") || !strings.Contains(cfg, "9007199254740995") || !strings.Contains(cfg, `"mark_id":5`) {
				t.Fatalf("敏感字段或无关字段处理错误 %s", cfg)
			}
			got, _, ok := readObserved(f.dir)
			if !ok || got[tMAC] != f.rules[tMAC] {
				t.Fatal("导出改变了运行中的配置")
			}
			dst := t.TempDir()
			if _, err := RestoreBackupBundle(dst, b); err != nil {
				t.Fatal(err)
			}
			got, _, ok = readObserved(dst)
			if !ok || got[tMAC] != expect {
				t.Fatalf("恢复得到临时数值，want %+v got %+v", expect, got[tMAC])
			}
		})
	}
}

func TestPolicyBackupReplacesOldOverrideAndKeepsLocalUsage(t *testing.T) {
	src := newFixture(t)
	src.rules[tMAC] = limitRule{DownKbit: 2000, UpKbit: 1000}
	src.writeRules()
	// 明确空策略，目的地取消原窗口。导入值恰好与原时段值相同。
	writeFileT(t, src.c.policyPath(), `{"version":1,"devices":{}}`)
	b := policyBundle(t, src.dir)
	dst := policyNight(t, true)
	dst.writeDevices(map[string][2]int64{tMAC: {127, 91}})
	dst.tickExpect(at(28, 22, 0), 1, "先建立原时段")
	s := newServer(dst.dir)
	response := policyBackupPost(t, s, b)
	if asString(response["policy_warning"]) != "" {
		t.Fatal(response)
	}
	for _, restart := range []bool{false, true} {
		if restart {
			s = newServer(dst.dir)
		}
		s.limitCtl.apply = func(string, limitRule, limitRule) applyResult {
			t.Fatalf("旧基线覆盖导入目标，restart=%v", restart)
			return applyResult{}
		}
		s.limitCtl.tick(at(28, 22, 1))
		if got := s.limitCtl.st.Devices[tMAC].Usage.DayBytes; got != 218 {
			t.Fatalf("本机用量丢失 %d", got)
		}
	}
}

func TestPolicyLegacyBackupWarnsAndKeepsKnownBlock(t *testing.T) {
	src := policyTransition(t)
	// 模拟旧格式：不包含手动基线，也没有区分临时覆盖的标志。
	legacy := map[string][]byte{}
	b := V6BackupBundle{SchemaVersion: "6.1", Files: map[string]json.RawMessage{}, FileCount: 2}
	for _, name := range []string{"rules.json", "limit_policies.json"} {
		raw, err := os.ReadFile(filepath.Join(src.dir, "data", name))
		if err != nil {
			t.Fatal(err)
		}
		legacy[name], err = canonicalCompactJSON(raw)
		if err != nil {
			t.Fatal(err)
		}
		b.Files[name] = legacy[name]
	}
	b.SHA256, b.FileSHA256 = computeBackupManifestSHA256(legacy)
	dst := newFixture(t)
	s := newServer(dst.dir)
	response := policyBackupPost(t, s, b)
	if asString(response["policy_warning"]) == "" {
		t.Fatal("没有说明旧备份缺少手动基线")
	}
	s.limitCtl.apply = func(string, limitRule, limitRule) applyResult {
		t.Fatal("不能猜测旧备份的原始手动规则并擅自解封")
		return applyResult{}
	}
	s.limitCtl.tick(at(29, 8, 1))
	got, _, ok := readObserved(dst.dir)
	if !ok || !got[tMAC].Blocked {
		t.Fatal("旧版封锁意图不明确时不能自动放行")
	}
}
