package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStudioOnlyMigratesPersistentConsent(t *testing.T) {
	for _, tc := range []struct {
		name, config, marker, content, mode string
		expand, promote                     bool
	}{
		{"仅残留运行标记", "", "", "", "off", true, true},
		{"旧触摸文件", "", "self_capture.optin", "", "smart_screen", false, false},
		{"旧授权", "", "self_capture.optin", "1\n", "smart_screen", false, false},
		{"旧持久开关", "", "self_capture.enabled", "enabled\n", "smart_screen", false, false},
		{"禁用标志", "", "self_capture.optin", "0", "off", false, false},
		{"旧版备份", `{"self_capture_opt_in":true,"auto_expand":true}`, "", "", "smart_screen", true, false},
		{"旧版冲突", `{"enabled":true,"opt_in":false}`, "", "", "off", false, false},
		{"失效策略", "{", "self_capture.optin", "1", "off", false, false},
		{"关闭优先", `{"mode":"off"}`, "self_capture.optin", "enabled", "off", false, false},
		{"未知模式", `{"mode":"unknown"}`, "self_capture.optin", "enabled", "off", false, false},
		{"现有偏好", `{"mode":"smart_screen","auto_promote":true}`, "", "", "smart_screen", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, sub := range []string{"data", "run"} {
				if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
					t.Fatal(err)
				}
			}
			put := func(path, content string) {
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for _, file := range []string{"self_capture.enabled", "auto_expand.enabled", "auto_promote.enabled"} {
				put(filepath.Join(dir, "run", file), "enabled\n")
			}
			if tc.marker != "" {
				put(filepath.Join(dir, "data", tc.marker), tc.content)
			}
			if tc.config != "" {
				put(selfPolicyPath(dir), tc.config)
			}
			got := loadStudioPolicy(dir)
			if got.Mode != tc.mode || got.AutoExpand != tc.expand || got.AutoPromote != tc.promote {
				t.Fatalf("迁移与持久偏好不符 %+v", got)
			}
		})
	}
}

func TestStudioLeaseOnlyRetainsPreviousConsent(t *testing.T) {
	studioMu.Lock()
	defer studioMu.Unlock()
	savedDir, savedPolicy := studioLoadedDir, studioPolicy
	defer func() { studioLoadedDir, studioPolicy = savedDir, savedPolicy }()
	for _, prev := range []string{"off", "smart_screen"} {
		dir := t.TempDir()
		for _, sub := range []string{"data", "run"} {
			if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
				t.Fatal(err)
			}
		}
		now := time.Now()
		s := &server{hncDir: dir}
		studioLoadedDir = dir
		studioPolicy = selfStudioPolicy{Mode: "lease_15m", PrevMode: prev, LeaseEndUnix: now.Unix() + 120}
		if err := os.WriteFile(selfOptInPath(dir), []byte("enabled\n"), 0600); err != nil {
			t.Fatal(err)
		}
		saveStudioPolicyLocked(dir)
		if active, _, _ := reconcileStudioFlagsLocked(s, now); !active {
			t.Fatal("快训未启用")
		}
		if _, err := os.Stat(selfOptInPath(dir)); (err == nil) != (prev == "smart_screen") {
			t.Fatalf("快训改变原有常驻授权 %q: %v", prev, err)
		}
		if p := loadStudioPolicy(dir); p.Mode != "lease_15m" || p.PrevMode != prev || p.LeaseEndUnix != now.Unix()+120 {
			t.Fatalf("快训无法恢复 %+v", p)
		}
	}
}
