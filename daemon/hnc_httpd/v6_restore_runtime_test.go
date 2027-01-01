package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newRestoreTarget(t *testing.T) (*server, *http.ServeMux) {
	t.Helper()
	s, mux, dir := newV6TestMux(t)
	s.registerV6ScreenshotPackRoutes(mux)
	mux.HandleFunc("/api/action", s.handleAction)
	mux.HandleFunc("/api/templates", s.apiTemplates)
	writeFileT(t, filepath.Join(dir, "run/native_dp.disabled"), "1")
	writeFileT(t, filepath.Join(dir, "run/hnc_state"), "PENDING")
	writeFileT(t, filepath.Join(dir, "bin/webui_guard.sh"), "echo WEBUI_GUARD=applied mode=all entries=0 v6=1\n")
	writeFileT(t, rulesFilePath(dir), `{"devices":{},"whitelist":[],"blacklist":[]}`)
	t.Cleanup(func() { v6Registry.Delete(s); s.dnsTK().Shutdown() })
	return s, mux
}

func restoreJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// 新版先拒绝导出坏配置。另行构造摘要正确的旧包，仍要验证恢复端会拒绝同一份内容。
func restoreInput(t *testing.T, dir, bad string, names ...string) V6BackupBundle {
	t.Helper()
	if bad == "" {
		return policyBundle(t, dir)
	}
	if b, err := ExportBackupBundle(dir); err == nil || len(b.Files) != 0 || !strings.Contains(err.Error(), bad) {
		t.Fatalf("导出未明确拒绝 %s: %v", bad, err)
	}
	files := make(map[string]string, len(names))
	for _, name := range names {
		files[name] = filterRead(t, filepath.Join(dir, "data", name))
	}
	return filterBundle(t, files)
}

func TestBackupRuntimeValidation(t *testing.T) {
	const nameKey = "device_names.json"
	for _, tc := range []struct {
		label      string
		kbps, pct  int
		names, bad string
	}{
		{"下界", 128, 50, `{"02:AA:00:00:00:02":"新"}`, ""},
		{"上界", 1000000, 98, "{}", ""},
		{"更新限速过低", 127, 50, "{}", "update_leash.json"},
		{"更新限速过高", 1000001, 50, "{}", "update_leash.json"},
		{"护航过低", 128, 49, "{}", "vector_express.json"},
		{"护航过高", 128, 99, "{}", "vector_express.json"},
		{"备注大小写别名", 128, 50, `{"02:AA:00:00:00:02":"甲","02:aa:00:00:00:02":"乙"}`, nameKey},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dst, mux := newRestoreTarget(t)
			src := t.TempDir()
			seed := func(dir string, kbps, pct int, names string) {
				writeFileT(t, filepath.Join(dir, "data/update_leash.json"), fmt.Sprintf(`{"enabled":true,"leash_kbps":%d}`, kbps))
				writeFileT(t, filepath.Join(dir, "data/vector_express.json"), fmt.Sprintf(`{"enabled":true,"bg_ceil_pct":%d}`, pct))
				writeFileT(t, filepath.Join(dir, "data", nameKey), names)
			}
			seed(dst.hncDir, 2000, 80, `{"02:aa:00:00:00:04":"旧"}`)
			seed(src, tc.kbps, tc.pct, tc.names)
			old := policyBundle(t, dst.hncDir)
			srcBundle := restoreInput(t, src, tc.bad, "update_leash.json", "vector_express.json", nameKey)
			off := newMockActivityFeed(Activity{Known: true, HotspotActive: false})
			state := dst.v6State()
			state.leash.activityHook = off.Read
			state.express.activityHook = off.Read
			state.leash.ReloadFromDisk()
			state.express.ReloadFromDisk()
			if state.leash.cfg.LeashKbps != 2000 || state.express.cfg.BgCeilPct != 80 {
				t.Fatal("初始配置未载入")
			}
			post := doV6JSONReq(t, mux, "POST", "/api/backup", restoreJSON(t, srcBundle))
			t.Logf("leash=%d express=%d HTTP=%d response=%s", tc.kbps, tc.pct, post.Code, post.Body.String())
			if tc.bad != "" {
				if post.Code != 400 || !strings.Contains(post.Body.String(), tc.bad) {
					t.Errorf("无效配置未拒绝或未标明文件")
				}
				if old.SHA256 != policyBundle(t, dst.hncDir).SHA256 {
					t.Error("拒绝时修改了原有配置")
				}
			} else if post.Code != 200 || !strings.Contains(post.Body.String(), `"status":"applied"`) {
				t.Error("合法边界未完整恢复")
			}
			wantRate, wantPct := tc.kbps, tc.pct
			if tc.bad != "" {
				wantRate, wantPct = 2000, 80
			}
			if state.leash.cfg.LeashKbps != wantRate || state.leash.configError != "" || state.express.cfg.BgCeilPct != wantPct || state.express.configError != "" {
				t.Error("运行中的引擎未保留可用配置")
			}
			if r := actionDeviceRename(dst.hncDir, map[string]string{"mac": "02:00:00:00:00:99", "name": "正常"}); !r.OK {
				t.Errorf("恢复后不能改名 %v", r)
			}
			if _, err := os.Stat(filepath.Join(dst.hncDir, "data", backupTxnDir)); !os.IsNotExist(err) {
				t.Errorf("残留事务 %v", err)
			}
		})
	}
}

// 文件已发布、引擎重新加载前被另一位管理者替换。不能只凭事务结果显示完全生效。
func TestBackupReportsUnavailableRuntime(t *testing.T) {
	dst, mux := newRestoreTarget(t)
	src := t.TempDir()
	writeFileT(t, filepath.Join(src, "data/update_leash.json"), `{"enabled":true,"leash_kbps":1234}`)
	state := dst.v6State()
	path := filepath.Join(dst.hncDir, "data/update_leash.json")
	state.express.activityHook = func() (<-chan struct{}, Activity) {
		if _, err := os.Lstat(path); err == nil {
			writeFileT(t, path, `{"enabled":true,"leash_kbps":127}`)
		}
		return nil, Activity{Known: true, HotspotActive: false}
	}
	post := doV6JSONReq(t, mux, "POST", "/api/backup", restoreJSON(t, policyBundle(t, src)))
	var reply struct {
		Status   string
		Warnings []string
	}
	if err := json.Unmarshal(post.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if post.Code != 200 || reply.Status != "partial" || !strings.Contains(strings.Join(reply.Warnings, ","), "update_leash.json") || state.leash.configError == "" {
		t.Fatalf("引擎重载不可用却没有分项警告 %s", post.Body.String())
	}
}
