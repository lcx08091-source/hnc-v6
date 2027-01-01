package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type auxiliaryBackupFixture struct{ name, good, bad string }

var auxiliaryBackupFixtures = []auxiliaryBackupFixture{
	{"dpi_user_rules.json", `{"schema":1,"rules":[]}`, `{"schema":1,"rules":[{"scope":"device","kind":"ip","port":443,"value":"192.0.2.1"}]}`},
	{"self_policy.json", `{"mode":"off"}`, `{"mode":"unknown"}`},
	{"device_ident_override.json", `{"02:00:00:00:00:01":{"model":"甲"}}`, `{"02:00:00:00:00:01":"甲"}`},
	{"leakguard_config.json", `{"config":{"capacity":150}}`, `{"config":{"capacity":9}}`},
	{"leakguard_config.json", `{"config":{"capacity":200}}`, `{"config":{"capacity":400},"ignore_rules":[123]}`},
	{"mac_aliases.json", `{"02:00:00:00:00:01":"02:00:00:00:00:02"}`, `{"02:00:00:00:00:01":"02:00:00:00:00:02","02:00:00:00:00:02":"02:00:00:00:00:01"}`},
	{"vector_express.json", `{"bg_ceil_pct":80}`, `{"bg_ceil_pct":99}`},
	{"update_leash.json", `{"enabled":false,"leash_kbps":1234}`, `{"enabled":false,"leash_kbps":127}`},
}

func TestBackupAuxiliaryReaderParity(t *testing.T) {
	for _, tc := range auxiliaryBackupFixtures {
		t.Run(tc.name, func(t *testing.T) {
			s, mux := newRestoreTarget(t)
			importFrom := func(src, bad string) (int, string) {
				dir := t.TempDir()
				writeFileT(t, filepath.Join(dir, "data", tc.name), src)
				w := doV6JSONReq(t, mux, "POST", "/api/backup", restoreJSON(t, restoreInput(t, dir, bad, tc.name)))
				return w.Code, w.Body.String()
			}
			if code, reply := importFrom(tc.good, ""); code != 200 {
				t.Fatalf("合法配置无法导入 %d %s", code, reply)
			}
			path := filepath.Join(s.hncDir, "data", tc.name)
			old := filterRead(t, path)
			if code, reply := importFrom(tc.bad, tc.name); code != 400 || !strings.Contains(reply, tc.name) || filterRead(t, path) != old {
				t.Errorf("异常配置覆盖了原件或未标明文件 %d %s", code, reply)
			}
		})
	}
}

func TestBackupLegacyLeakGuardRemainsEditable(t *testing.T) {
	s, mux := newRestoreTarget(t)
	src := t.TempDir()
	writeFileT(t, filepath.Join(src, "data/leakguard_config.json"), `{"config":{"capacity":450},"ignore_rules":["old.example.org"]}`)
	bundle := policyBundle(t, src)
	for range 2 {
		if w := doV6JSONReq(t, mux, "POST", "/api/backup", restoreJSON(t, bundle)); w.Code != 200 {
			t.Fatal(w.Body.String())
		}
		if got := policyBundle(t, s.hncDir); got.FileSHA256["leakguard_config.json"] != bundle.FileSHA256["leakguard_config.json"] {
			t.Fatal("只读重载修改了原备份")
		}
		w := doV6JSONReq(t, mux, "POST", "/api/leakguard/config", `{"cooldown_sec":120}`)
		if w.Code != 200 {
			t.Fatalf("恢复后无法编辑 %d %s", w.Code, w.Body.String())
		}
		var state leakGuardPersistFile
		if err := json.Unmarshal([]byte(filterRead(t, s.v6State().leakGuard.persistPath())), &state); err != nil ||
			state.Config.CooldownSec != 120 || state.Config.Capacity != 450 || len(state.IgnoreRules) != 1 || state.IgnoreRules[0].DstHost != "old.example.org" {
			t.Fatalf("旧配置编辑后内容有误 %+v %v", state, err)
		}
	}
}

func TestIdentEditPreservesUnreadableSource(t *testing.T) {
	dir := t.TempDir()
	path := identOverridePath(dir)
	p := map[string]string{"mac": "02:00:00:00:00:01", "model": "新"}
	for _, old := range []string{`{"02:00:00:00:00:02":"乙"}`, `{`, `null`} {
		writeFileT(t, path, old)
		if actionDeviceIdentSet(dir, p).OK || filterRead(t, path) != old {
			t.Errorf("编辑覆盖了不可读的原件 %s", old)
		}
	}
	writeFileT(t, path, `{"02:00:00:00:00:02":{"model":"乙"}}`)
	if !actionDeviceIdentSet(dir, p).OK || len(readIdentOverrides(dir)) != 2 {
		t.Fatal("原件更正后编辑丢失已有记录")
	}
}

func TestBackupStudioLeaseEndsDuringReload(t *testing.T) {
	s := studioSaveFixture(t)
	now := time.Now()
	path := selfPolicyPath(s.hncDir)
	writeFileT(t, path, restoreJSON(t, selfStudioPolicy{Mode: "lease_15m", PrevMode: "smart_screen", LeaseEndUnix: now.Unix() + 30}))
	syncAt := func(at time.Time) bool {
		studioMu.Lock()
		defer studioMu.Unlock()
		active, _, _, _ := syncStudioFlagsLocked(s, at)
		return active
	}
	if !syncAt(now) {
		t.Fatal("原快训未启动")
	}
	studioMu.Lock()
	armStudioLeaseLocked(s)
	studioMu.Unlock()
	// 恢复已发布文件，快训到期先于热重载。
	if _, err := restoreBackupFiles(s.hncDir, map[string][]byte{"self_policy.json": []byte(`{"mode":"off"}`)}, false); err != nil {
		t.Fatal(err)
	}
	studioMu.Lock()
	err := saveStudioPolicyLocked(s.hncDir)
	studioMu.Unlock()
	if err == nil {
		t.Errorf("旧会话在文件被替换后仍能保存")
	}
	syncAt(now.Add(time.Minute))
	if got := loadStudioPolicy(s.hncDir); got.Mode != "off" {
		t.Errorf("计时器覆盖了已恢复的关闭授权 %+v", got)
	}
	studioMu.Lock()
	armed := studioStopTimer != nil
	studioMu.Unlock()
	if armed {
		t.Error("旧快训计时器仍在运行")
	}
	s.invalidateServerJSONCaches()
	if syncAt(now.Add(time.Minute)) {
		t.Error("热重载后仍在采集")
	}
	if _, err := os.Stat(s.selfFlagPath()); !os.IsNotExist(err) {
		t.Errorf("恢复后残留采集标志 %v", err)
	}
}

func TestBackupStudioEditsBeforeReload(t *testing.T) {
	s := studioSaveFixture(t)
	if r := actionSelfStudioStart(s, map[string]string{"mode": "smart_screen"}); !r.OK {
		t.Fatal(r)
	}
	if _, err := restoreBackupFiles(s.hncDir, map[string][]byte{"self_policy.json": []byte(`{"mode":"off","auto_promote":true}`)}, false); err != nil {
		t.Fatal(err)
	}
	w := studioRequest(s.apiAutoExpandToggle, "POST", `{"enabled":true}`)
	if got := loadStudioPolicy(s.hncDir); w.Code != 200 || got.Mode != "off" || !got.AutoPromote || !got.AutoExpand {
		t.Errorf("偏好写入掩盖已恢复设置 %d %+v", w.Code, got)
	}
}

func TestBackupStudioCompactLimit(t *testing.T) {
	t.Run("本机采集", func(t *testing.T) {
		s, mux := newRestoreTarget(t)
		src := t.TempDir()
		writeFileT(t, selfPolicyPath(src), `{"mode":"smart_screen","extra":[`+strings.Repeat("0,", 12000)+`0]}`)
		w := doV6JSONReq(t, mux, "POST", "/api/backup", restoreJSON(t, policyBundle(t, src)))
		if w.Code != 200 || loadStudioPolicy(s.hncDir).Mode != "smart_screen" {
			t.Fatalf("导入后无法读回采集配置 %d %s", w.Code, w.Body.String())
		}
	})
	t.Run("前台识别", func(t *testing.T) {
		s, mux := newRestoreTarget(t)
		src := t.TempDir()
		writeFileT(t, fgExperimentPath(src), `{"fg_engine":"classic","extra":[`+strings.Repeat("0,", 12000)+`0]}`)
		w := doV6JSONReq(t, mux, "POST", "/api/backup", restoreJSON(t, policyBundle(t, src)))
		if w.Code != 200 || fgEngineFor(s.hncDir) != fgEngineClass {
			t.Errorf("导入后无法读回前台识别引擎 %d %s", w.Code, w.Body.String())
		}
		if err := saveFgEngineConfig(s.hncDir, fgEngineHMM); err != nil || fgEngineFor(s.hncDir) != fgEngineHMM {
			t.Errorf("恢复后无法再设置前台识别引擎 %v", err)
		}
	})
}

func TestBackupPendingInvalidAuxiliarySource(t *testing.T) {
	fixtures := append([]auxiliaryBackupFixture(nil), auxiliaryBackupFixtures...)
	for _, limit := range []struct {
		name, good string
		size       int
	}{
		{"self_policy.json", `{"mode":"off"}`, studioPolicyLimit},
		{"dpi_experiment.json", `{"fg_engine":"classic"}`, 64 << 10},
		{"mac_aliases.json", `{}`, v6BackupMaxSingleFile},
		{"thermo_cruise.json", `{"enabled":false}`, v6BackupMaxSingleFile},
		{"app_limits.json", `{"version":1,"items":[]}`, appLimitConfigMaxBytes},
		{"dpi_user_rules.json", `{"schema":1,"rules":[]}`, dpiUserMaxBytes},
	} {
		fixtures = append(fixtures, auxiliaryBackupFixture{limit.name, limit.good, limit.good + strings.Repeat(" ", limit.size)})
	}
	for _, tc := range fixtures {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data := filepath.Join(dir, "data")
			path := filepath.Join(data, tc.name)
			writeFileT(t, path, tc.good)
			if tc.name == "app_limits.json" {
				writeFileT(t, filepath.Join(data, backupTxnFlat), "")
			}
			if _, err := stageBackupTransaction(data, map[string][]byte{tc.name: []byte(tc.good + " ")}); err != nil {
				t.Fatal(err)
			}
			writeFileT(t, path, tc.bad)
			if recoverInterruptedBackup(dir) == nil || filterRead(t, path) != tc.bad || checkConfigWriteTarget(dir) == nil {
				t.Error("无法加载的第三版也清除了中断日志")
			}
			third := tc.good + "\n"
			writeFileT(t, path, third)
			for range 2 {
				if err := recoverInterruptedBackup(dir); err != nil || filterRead(t, path) != third || checkConfigWriteTarget(dir) != nil {
					t.Fatalf("更正后无法完成回滚 %v", err)
				}
			}
		})
	}
}
