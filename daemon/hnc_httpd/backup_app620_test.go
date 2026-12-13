package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupApp620ValidateBeforeWrite(t *testing.T) {
	const one = `{"mac":"aa:bb:cc:dd:ee:05","app_id":"x","down_mbps":2}`
	for _, doc := range []string{`{"version":2,"items":[]}`, `{"items":null,"Items":[]}`, `{"items":[` + one + `,` + one + `]}`, `{"items":[` + strings.Replace(one, ":2", ":null", 1) + `]}`, `{"items":[` + strings.Replace(one, "aa:", " aa:", 1) + `]}`} {
		src, dst := t.TempDir(), t.TempDir()
		path := filepath.Join(dst, appLimitsJSONRelPath)
		flat := filepath.Join(dst, appLimitsFlatRelPath)
		writeFileT(t, path, `{"version":1,"items":[]}`)
		writeFileT(t, flat, "")
		writeFileT(t, filepath.Join(src, appLimitsJSONRelPath), doc)
		if _, err := ExportBackupBundle(src); err == nil {
			t.Errorf("无法导回的应用清单仍然导出 %s", doc)
		}
		writeFileT(t, filepath.Join(src, appLimitsJSONRelPath), `{"version":1,"items":[]}`)
		b, err := ExportBackupBundle(src)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := validateBackupBundle(b); err != nil {
			t.Fatal(err)
		}
		b.Files["app_limits.json"] = []byte(doc)
		m := map[string][]byte{}
		for name, raw := range b.Files {
			m[name], err = canonicalCompactJSON(raw)
			if err != nil {
				t.Fatal(err)
			}
		}
		b.SHA256, b.FileSHA256 = computeBackupManifestSHA256(m)
		if err := validateBackupFileSemantics("app_limits.json", []byte(doc)); err == nil {
			t.Errorf("无效应用清单通过语义校验 %s", doc)
		}
		if _, err := RestoreBackupBundle(dst, b); err != nil && !strings.Contains(err.Error(), "app_limits.json") {
			t.Fatalf("错误未指向应用清单 %v", err)
		} else if err == nil {
			t.Errorf("无效应用清单被接受 %s", doc)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != `{"version":1,"items":[]}` {
			t.Errorf("错误覆盖配置 %s", doc)
		}
		if got, err := os.ReadFile(flat); err != nil || len(got) != 0 {
			t.Errorf("错误覆盖清单 %s", doc)
		}
	}
}

func TestBackupApp620RoundTrip(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	writeFileT(t, filepath.Join(src, appLimitsJSONRelPath), `{"Version":0,"Items":[{"mac":"AA-BB-CC-DD-EE-05","app_id":"user:Video","down_mbps":2.5}]}`)
	b, err := ExportBackupBundle(src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreBackupBundle(dst, b); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dst, appLimitsFlatRelPath))
	if err != nil || string(got) != "aa:bb:cc:dd:ee:05 user:Video 2.5\n" {
		t.Fatalf("恢复的旧版清单未规范化 %q %v", got, err)
	}
	if f, err := readRestoreAppLimits(dst); err != nil || len(f.Items) != 1 || f.Items[0].DownMbps != 2.5 {
		t.Fatalf("导回后无法重建 %+v %v", f, err)
	}
}

func TestBackupApp620CompactBound(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	// 旧版可能带有新版本不认识的附加字段。缩进后的尺寸大于应用读取上限。
	body := `{"items":[],"extension":[` + strings.Repeat("0,", 160000) + "1]}"
	writeFileT(t, filepath.Join(src, appLimitsJSONRelPath), body)
	b, err := ExportBackupBundle(src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreBackupBundle(dst, b); err != nil {
		t.Fatal(err)
	}
	if _, err := readAppLimits(dst); err != nil {
		t.Fatalf("恢复后应用清单不可读 %v", err)
	}
	b2, err := ExportBackupBundle(dst)
	if err != nil || b2.FileSHA256["app_limits.json"] != b.FileSHA256["app_limits.json"] {
		t.Fatalf("恢复后无法无损再导出 %v", err)
	}
}
