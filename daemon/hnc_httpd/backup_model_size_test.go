package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackupNativeModelRepeatedRestore(t *testing.T) {
	now := time.Unix(1810000000, 0).UTC()
	for _, count := range []int{128, 129, 209, startupMaxApps} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			src := t.TempDir()
			st := startupFor(src)
			st.loadLocked()
			next := st.learningCopyLocked()
			for i := 0; i < count; i++ {
				id := fmt.Sprintf("app-%03d", i)
				toks := make([]string, startupMaxTokens)
				for j := range toks {
					toks[j] = startupToken(fmt.Sprintf("edge%c%c-%c%c.routing.example.org", 'a'+i/26, 'a'+i%26, 'a'+j/26, 'a'+j%26))
				}
				for _, ts := range []int64{now.Unix() - 7200, now.Unix()} {
					next.table.addStart(id, "routing", toks, ts, true)
				}
			}
			if err := st.commitLearningLocked(next, now); err != nil {
				t.Fatal(err)
			}
			first := policyBundle(t, src)
			for range 2 {
				dst := t.TempDir()
				if _, err := RestoreBackupBundle(dst, first); err != nil {
					t.Fatal(err)
				}
				restored := startupFor(dst)
				restored.loadLocked()
				if restored.loadErr != nil || len(restored.table.apps) != count {
					t.Fatalf("启动指纹丢失 %d/%d %v", len(restored.table.apps), count, restored.loadErr)
				}
				for id, app := range restored.table.apps {
					if len(app.Tokens) != startupMaxTokens {
						t.Fatalf("%s 指纹不全 %d", id, len(app.Tokens))
					}
				}
				got := policyBundle(t, dst)
				if !bytes.Equal(first.Files["startup_fp.json"], got.Files["startup_fp.json"]) {
					t.Fatal("模型重导后已改变")
				}
				first = got
			}
		})
	}
}

func TestBackupCompactOutputAndRollbackBounds(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	const name = "v6_extensions.json"
	raw := "{\"numbers\":[" + strings.Repeat("0,", 140000) + "1]}"
	writeFileT(t, filepath.Join(src, "data", name), raw)
	proto := newPrototypeStore()
	proto.ObserveSample("video", strings.Repeat("v", 600<<10), "video", []string{"p"}, [protoSPLTDim]int16{}, 1800000000)
	if err := proto.save(src, nil); err != nil {
		t.Fatal(err)
	}
	b := policyBundle(t, src)
	if _, err := RestoreBackupBundle(dst, b); err != nil {
		t.Fatal(err)
	}
	if p, _, err := readPrototypeStore(dst); err != nil || p.AppCount() != 1 {
		t.Fatalf("原型未读回 %v", err)
	}
	if after := policyBundle(t, dst); after.SHA256 != b.SHA256 {
		t.Fatal("重导后摘要不符")
	}
	root := t.TempDir()
	files, err := rollbackSnapshotFiles(dst)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRollbackConfig(root, files); err != nil {
		t.Fatal(err)
	}
	got, err := readRollbackConfig(dst, filepath.Join(root, "data_cfg"))
	if err != nil || !bytes.Equal(got["dpi_fp_prototypes.json"], b.Files["dpi_fp_prototypes.json"]) {
		t.Fatalf("回滚快照未保留完整模型 %v", err)
	}
}

func TestBackupRejectsExpandedJSONBeforePublishing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data", "v6_extensions.json")
	writeFileT(t, path, `{"value":"`+strings.Repeat("&", 100000)+`"}`)
	if _, err := ExportBackupBundle(dir); err == nil {
		t.Fatal("规范化超限的备份不应成功导出")
	}
	writeFileT(t, path, `{"before":true}`)
	tooBig := []byte(`{"value":"` + strings.Repeat("a", startupFileMaxBytes) + `"}`)
	b := policyBundle(t, dir)
	b.Files["startup_fp.json"] = json.RawMessage(tooBig)
	b.FileCount++
	if _, err := RestoreBackupBundle(dir, b); err == nil || !strings.Contains(err.Error(), "startup_fp.json") {
		t.Fatalf("超界导入未在校验阶段报错 %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != `{"before":true}` {
		t.Fatal("失败覆盖旧配置")
	}
}

func TestBackupDownloadMetadataAndSeparateModelBudget(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	writeFileT(t, filepath.Join(src, "data", "templates.json"), `{"simple":{"down_mbps":8.50}}`)
	writeFileT(t, filepath.Join(dst, "run", "native_dp.disabled"), "1")
	proto := newPrototypeStore()
	proto.ObserveSample("video", "a", "video", []string{"p"}, [protoSPLTDim]int16{}, 1800000000)
	if err := proto.save(src, nil); err != nil {
		t.Fatal(err)
	}
	// 使模型恰好达到读取上限，但整包还有清单及其他配置。
	raw, err := os.ReadFile(protoStorePath(src))
	if err != nil {
		t.Fatal(err)
	}
	full := bytes.Replace(raw, []byte(`"app_name":"a"`), []byte(`"app_name":"`+strings.Repeat("a", protoStoreMaxBytes-len(raw)+1)+`"`), 1)
	if len(full) != protoStoreMaxBytes {
		t.Fatal("模型样本未达到边界")
	}
	writeFileT(t, protoStorePath(src), string(full))
	mux := http.NewServeMux()
	newServer(dst).registerV6ScreenshotPackRoutes(mux)
	post := func(b []byte, code int) {
		t.Helper()
		req := httptest.NewRequest("POST", "/api/backup", bytes.NewReader(b))
		req.RemoteAddr = "127.0.0.1:14000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HNC-CSRF", "1")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != code {
			t.Fatalf("POST /api/backup %d 应为 %d，%.300s", w.Code, code, w.Body.String())
		}
	}
	for _, dir := range []string{src, dst} {
		w := httptest.NewRecorder()
		newServer(dir).apiBackupGet(w, httptest.NewRequest("GET", "/api/backup?download=1", nil))
		var bundle V6BackupBundle
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &bundle) != nil || w.Body.Len() <= int(v6BackupMaxBodyBytes) {
			t.Fatalf("完整大模型导出失败 %d，%.100s", w.Code, w.Body.String())
		}
		if w.Header().Get("X-HNC-Backup-SHA256") != bundle.SHA256 || w.Header().Get("X-HNC-Backup-Count") != "2" || len(bundle.Files) != 2 {
			t.Fatalf("下载回执与实际快照不符 %v", w.Header())
		}
		if !bytes.Contains(bundle.Files["templates.json"], []byte("8.50")) || len(bundle.Files["dpi_fp_prototypes.json"]) != len(full) {
			t.Fatal("快照改变")
		}
		if dir == src {
			post(w.Body.Bytes(), 200)
		}
	}
	// 模型余量不允许普通配置、未知字段或空白借用。
	post([]byte(`{"files":{},"extra":"`+strings.Repeat("a", int(v6BackupMaxBodyBytes))+`"}`), 413)
}
