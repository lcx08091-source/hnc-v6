package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHotspotSavePublicationAndDurability(t *testing.T) {
	for _, tc := range []struct {
		label                      string
		mode                       os.FileMode
		status, config, durability string
		changed                    bool
	}{
		{"正常", 0700, "saved", "verified", "verified", true},
		{"无法创建候选文件", 0500, "failed", "failed", "skipped", false},
		{"已替换但无法同步目录", 0300, "partial", "verified", "unknown", true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dir := t.TempDir()
			data := filepath.Join(dir, "data")
			path := rulesFilePath(dir)
			writeFileT(t, path, `{"devices":{},"hotspot_auto":false,"hotspot_delay":60}`)
			if err := os.Chmod(data, tc.mode); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(data, 0700)
			if tc.mode == 0300 {
				if f, err := os.Open(data); err == nil {
					f.Close()
					t.Skip("本机权限允许直接读取只写目录")
				}
			} else if tc.mode == 0500 {
				if f, err := os.CreateTemp(data, "probe"); err == nil {
					f.Close()
					t.Skip("本机权限允许向只读目录写入")
				}
			}
			got := actionHotspotSave(dir, map[string]string{"delay_sec": "177", "autostart": "true", "password": "secret-pass"})
			if err := os.Chmod(data, 0700); err != nil {
				t.Fatal(err)
			}
			fresh := configHTTP(t, newServer(dir).apiConfig, "/api/config", 200)
			t.Logf("mode=%04o result=%+v auto=%v delay=%v", tc.mode, got, fresh["hotspot_autostart"], fresh["hotspot_delay_sec"])
			if got.OK != (tc.mode == 0700) || got.Status != tc.status || got.Steps["config"] != tc.config || got.Steps["durability"] != tc.durability {
				t.Errorf("保存结果不准确 %+v", got)
			}
			if b, err := json.Marshal(got); err != nil || strings.Contains(string(b), "secret-pass") {
				t.Error("回执泄漏密码")
			}
			want := float64(60)
			if tc.changed {
				want = 177
			}
			if fresh["hotspot_autostart"] != tc.changed || fresh["hotspot_delay_sec"] != want {
				t.Errorf("重新加载的热点设置有误 %v", fresh)
			}
			if files, err := filepath.Glob(filepath.Join(data, ".rules.json.tmp.*")); err != nil || len(files) != 0 {
				t.Fatalf("残留临时文件 %v %v", files, err)
			}
		})
	}
}
