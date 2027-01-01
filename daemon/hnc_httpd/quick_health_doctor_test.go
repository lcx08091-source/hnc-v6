package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestQuickHealthDoctorChecksRealTargets(t *testing.T) {
	for _, tc := range []struct {
		label, broken, backup, content string
		supported, mixed, noOp         bool
	}{
		{"template", "templates", "templates", "{}", true, false, false},
		{"bad_backup", "templates", "templates", "{", false, false, false},
		{"array_backup", "templates", "templates", "[]", false, false, false},
		{"duplicate_keys", "templates", "templates", `{"sample":{},"sample":{}}`, false, false, false},
		{"wrong_name", "templates", "templates", "{}", false, false, false},
		{"archive", "templates", "templates", "{}", false, false, false},
		{"bad_tokens", "remote_tokens", "remote_tokens", `{"tokens":null}`, false, false, false},
		{"bad_names", "device_names", "device_names", `{"unknown": null}`, false, false, false},
		{"bad_rules_switch", "rules", "rules", `{"auth_required":"false"}`, false, false, false},
		{"older_valid", "templates", "templates", `{"usable":{}}`, true, false, false},
		{"script_removed_file", "templates", "templates", "{}", true, false, true},
		{"unrelated", "templates", "rules", "{}", false, false, false},
		{"without_backup", "templates", "", "", false, false, false},
		{"device_owner", "devices", "devices", "{}", false, false, false},
		{"policy", "limit_policies", "limit_policies", "{}", false, false, false},
		{"limits", "app_limits", "app_limits", `{"version":1,"items":[]}`, false, false, false},
		{"mixed", "templates", "templates", "{}", true, true, false},
		{"script_noop", "templates", "templates", "{}", true, false, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dir := setupQuickHealthTestDir(t)
			for _, n := range []string{"hnc_json", "json_guard.sh", "json_doctor.sh"} {
				raw, err := os.ReadFile(filepath.Join("..", "..", "bin", n))
				if err != nil {
					t.Fatal(err)
				}
				if tc.noOp && n == "json_doctor.sh" {
					raw = []byte("echo 'repair complete: repaired=1 failed=0'\n")
					if tc.label == "script_removed_file" {
						raw = []byte("rm -f \"$HNC/data/templates.json\"\n")
					}
				}
				if err := os.WriteFile(filepath.Join(dir, "bin", n), raw, 0755); err != nil {
					t.Fatal(err)
				}
			}
			target := tc.broken + ".json"
			writeFileT(t, filepath.Join(dir, "data", target), "{")
			if tc.mixed {
				writeFileT(t, filepath.Join(dir, "data", "devices.json"), "{")
			}
			if tc.backup != "" {
				backupDir := filepath.Join(dir, "data", ".json_backups")
				name := tc.backup + ".json.1.bak"
				switch tc.label {
				case "wrong_name":
					name = "templates.json.bak"
				case "archive":
					name = "templates.json.1.bad.bak"
				case "older_valid":
					newer := filepath.Join(backupDir, "templates.json.2.bak")
					writeFileT(t, newer, `{"invalid":{},"invalid":{}}`)
					future := time.Now().Add(time.Hour)
					if err := os.Chtimes(newer, future, future); err != nil {
						t.Fatal(err)
					}
				}
				writeFileT(t, filepath.Join(backupDir, name), tc.content)
			}
			s := newServer(dir)
			check := func() QuickHealthCheckItem { return s.evalTmpfsConfigCard(dir, defaultQuickHealthEnv()) }
			before := check()
			if before.Status != qhStatusFail || (before.FixAction == "json_doctor_repair") != tc.supported || (before.FixKind == qhFixAction) != tc.supported {
				t.Errorf("修复入口与可用备份不一致 %+v", before)
			}
			r := httptest.NewRequest("POST", "/api/action", strings.NewReader(`{"action":"json_doctor_repair"}`))
			r.RemoteAddr = "127.0.0.1:9000"
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-HNC-CSRF", "1")
			w := httptest.NewRecorder()
			s.handleAction(w, r)
			var result struct {
				OK     bool
				Status string
				Repair struct {
					Repaired  int      `json:"repaired_count"`
					Remaining []string `json:"remaining_files"`
				} `json:"json_repair"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			fixed := 0
			want := []string{target}
			if tc.supported && !tc.noOp {
				fixed = 1
				want = nil
			}
			if tc.mixed {
				want = []string{"devices.json"}
			}
			if result.OK != (len(want) == 0) || (w.Code == 200) != result.OK || result.Repair.Repaired != fixed || !slices.Equal(result.Repair.Remaining, want) || tc.mixed && result.Status != actionStatusPartial {
				t.Errorf("复查结果不符 HTTP %d，%s", w.Code, w.Body.String())
			}
			if fixed == 1 {
				content, err := os.ReadFile(filepath.Join(dir, "data", target))
				if err != nil || string(content) != tc.content {
					t.Errorf("恢复的内容与有效备份不一致 %.120s %v", content, err)
				}
			}
			if tc.label == "script_removed_file" {
				return
			} // 可选文件消失时常规体检不报错，动作仍须报告修复失败。
			after := check()
			if !slices.Equal(after.Metrics["json_bad_files"].([]string), want) || after.FixAction == "json_doctor_repair" && !tc.noOp {
				t.Fatalf("复测仍不符 %+v", after)
			}
		})
	}
}

func TestQuickHealthConfigShape(t *testing.T) {
	for _, tc := range []struct{ file, bad, good string }{
		{"rules.json", `{"devices":[]}`, `{"devices":{}}`},
		{"device_names.json", `{"aa:bb:cc:dd:ee:ff":null}`, `{"aa:bb:cc:dd:ee:ff":"平板"}`},
		{"templates.json", `{"模板":{},"模板":{}}`, `{"模板":{}}`},
		{"remote_tokens.json", `{"tokens":null}`, `{"tokens":{}}`},
		{"devices.json", `{"aa:bb:cc:dd:ee:ff":null}`, `{"aa:bb:cc:dd:ee:ff":{}}`},
		{"limit_policies.json", `{"devices":null}`, `{"version":1,"devices":{}}`},
		{"app_limits.json", `{"items":{}}`, `{"version":1,"items":[]}`},
	} {
		t.Run(tc.file, func(t *testing.T) {
			dir := setupQuickHealthTestDir(t)
			s := newServer(dir)
			path := filepath.Join(dir, "data", tc.file)
			writeFileT(t, path, tc.bad)
			card := s.evalTmpfsConfigCard(dir, defaultQuickHealthEnv())
			if card.Status != qhStatusFail || !slices.Equal(card.Metrics["json_bad_files"].([]string), []string{tc.file}) {
				t.Errorf("文件结构已损坏却报 %s，异常文件 %v", card.Status, card.Metrics["json_bad_files"])
			}
			if result := actionJSONDoctorRepair(s); result.OK || !slices.Equal(result.JSONRepair.RemainingFiles, []string{tc.file}) {
				t.Errorf("无备份却报告已修好 %+v", result)
			}
			writeFileT(t, path, tc.good)
			if card := s.evalTmpfsConfigCard(dir, defaultQuickHealthEnv()); card.Metrics["json_bad_count"] != 0 {
				t.Errorf("有效配置误报损坏 %+v", card)
			}
		})
	}
}

func TestQuickHealthCurrentHotspotOnly(t *testing.T) {
	dir := setupQuickHealthTestDir(t)
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:ap1")
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{
		"aa:bb:cc:dd:ee:01":{"iface":"ap0","online":true},
		"aa:bb:cc:dd:ee:02":{"iface":"ap1","online":true},
		"aa:bb:cc:dd:ee:03":{"online":true},
		"aa:bb:cc:dd:ee:04":{"iface":"ap1","online":true,"sim":true},
		"02:5e:00:00:00:05":{"iface":"ap1","online":true}
	}`)
	env := defaultQuickHealthEnv()
	env.IfaceIPv4 = func(string) string { return "192.168.43.1" }
	card, _ := newServer(dir).evalHotspotForwardCard(dir, time.Now(), env)
	if got := card.Metrics["online_devices"]; got != 2 {
		t.Errorf("切换到 ap1 后仍报 %v 台，当前接口一台、旧版无接口标识一台", got)
	}
}

func TestQuickHealthDoctorRepairsCheckedFiles(t *testing.T) {
	dir := setupQuickHealthTestDir(t)
	for _, name := range []string{"hnc_json", "json_guard.sh", "json_doctor.sh"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		writeFileT(t, filepath.Join(dir, "bin", name), string(raw))
	}
	data := filepath.Join(dir, "data")
	if err := os.Remove(filepath.Join(data, "rules.json")); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, filepath.Join(data, "templates.json"), "")
	writeFileT(t, filepath.Join(data, "device_names.json"), `{"aa:bb:cc:dd:ee:ff":null}`)
	good := map[string]string{
		"rules.json":        `{"devices":{}}`,
		"templates.json":    `{"旧模板":{}}`,
		"device_names.json": `{"aa:bb:cc:dd:ee:ff":"平板"}`,
	}
	for name, raw := range good {
		writeFileT(t, filepath.Join(data, ".json_backups", name+".1.bak"), raw)
	}
	r := actionJSONDoctorRepair(newServer(dir))
	if !r.OK || r.JSONRepair.RepairedCount != len(good) || len(r.JSONRepair.RemainingFiles) != 0 {
		t.Fatalf("缺失、空文件和字段类型损坏应分别恢复 %+v", r)
	}
	for name, want := range good {
		if got, err := os.ReadFile(filepath.Join(data, name)); err != nil || string(got) != want {
			t.Errorf("恢复结果 %s = %q，错误 %v", name, got, err)
		}
	}
}

func TestQuickHealthPanelFallback(t *testing.T) {
	dir := setupQuickHealthTestDir(t)
	s := newServer(dir)
	panel := filepath.Join(dir, "bin", "json_health_panel.sh")
	data := filepath.Join(dir, "data")
	writeFileT(t, filepath.Join(data, ".json_backups", "templates.json.1.bak"), "{}")
	writeFileT(t, filepath.Join(data, ".json_backups", "templates.json.2.bad.bak"), "{")
	check := func(wantOverall, wantNames string) {
		t.Helper()
		w := httptest.NewRecorder()
		s.apiJSONHealth(w, httptest.NewRequest("GET", "/api/json_health", nil))
		var r struct {
			Files       map[string]string `json:"files"`
			Overall     string            `json:"overall"`
			BackupCount int               `json:"backup_count"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Files["device_names.json"] != wantNames || r.Overall != wantOverall || r.BackupCount != 1 {
			t.Errorf("应为 %s，备注 %s，备份一份，实际 %d %.520s", wantOverall, wantNames, w.Code, w.Body.String())
		}
	}
	check("warn", "missing")
	writeFileT(t, filepath.Join(data, "device_names.json"), `{"aa:bb:cc:dd:ee:ff":null}`)
	check("fail", "bad")
	writeFileT(t, panel, "echo '{\"ok\":true,\"overall\":\"ok\",\"files\":{\"device_names.json\":\"ok\"},\"backup_count\":1}'\n")
	check("fail", "bad")
}

func TestQuickHealthBackupUnavailable(t *testing.T) {
	dir := setupQuickHealthTestDir(t)
	s := newServer(dir)
	check := func(available bool) {
		t.Helper()
		w := httptest.NewRecorder()
		s.apiJSONHealth(w, httptest.NewRequest("GET", "/api/json_health", nil))
		var r map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		card := s.evalTmpfsConfigCard(dir, defaultQuickHealthEnv())
		if available {
			if r["backup_count"] != float64(0) || card.Metrics["backup_count"] != 0 {
				t.Error("首次运行应显示没有备份")
			}
			return
		}
		if r["backup_count"] != nil || card.Metrics["backup_count"] != nil || card.Status == qhStatusOK {
			t.Errorf("备份路径异常时应显示不可用，面板 %v，体检 %v %v", r["backup_count"], card.Status, card.Metrics["backup_count"])
		}
	}
	if err := os.Remove(filepath.Join(dir, "data", ".json_backups")); err != nil {
		t.Fatal(err)
	}
	check(true)
	writeFileT(t, filepath.Join(dir, "data", ".json_backups"), "目录异常")
	check(false)
}
