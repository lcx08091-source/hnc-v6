package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func exportTestServer(t *testing.T) *server {
	t.Helper()
	prev := exportGetpropExec
	exportGetpropExec = nil
	t.Cleanup(func() { exportGetpropExec = prev })
	return newServer(t.TempDir())
}

func postTestExport(t *testing.T, s *server, from int64, note string) exportResponse {
	t.Helper()
	body, err := json.Marshal(exportRequest{From: from, To: from + 900, Notes: []string{note}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiExport(w, httptest.NewRequest("POST", "/api/export", bytes.NewReader(body)))
	var res exportResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil || res.Status != "ok" || res.DownloadURL == "" {
		t.Fatalf("POST /api/export %d %.300s", w.Code, w.Body.String())
	}
	return res
}

func getTestExport(t *testing.T, s *server, res exportResponse) (exportManifest, map[string]string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.apiExportFile(w, httptest.NewRequest("GET", res.DownloadURL, nil))
	if w.Code != 200 || res.SizeBytes <= 0 || int64(w.Body.Len()) != res.SizeBytes {
		t.Fatalf("GET %s %d，收到 %d 字节，回执 %d 字节", res.DownloadURL, w.Code, w.Body.Len(), res.SizeBytes)
	}
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), res.SizeBytes)
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil {
			t.Fatal(err)
		}
		entries[f.Name] = string(b)
	}
	var m exportManifest
	if err := json.Unmarshal([]byte(entries["manifest.json"]), &m); err != nil {
		t.Fatal(err)
	}
	return m, entries
}

func TestExportWindowClipsBothHistories(t *testing.T) {
	orig := time.Local
	time.Local = time.FixedZone("UTC+08", 8*3600)
	defer func() { time.Local = orig }()
	for _, hm := range [][2]int{{0, 15}, {7, 55}, {23, 55}} {
		t.Run(fmt.Sprintf("%02d%02d", hm[0], hm[1]), func(t *testing.T) {
			s := exportTestServer(t)
			from := time.Date(2026, 11, 2, hm[0], hm[1], 0, 0, time.Local).Unix()
			src, want := map[string]string{}, map[string]string{}
			for _, offset := range []int64{-5400, -1, 0, 300, 900, 901, 36000} {
				ts := time.Unix(from+offset, 0)
				for kind, day := range map[string]time.Time{"stats": ts.UTC(), "self_attrib": ts.Local()} {
					path := kind + "/" + kind + "." + day.Format("20060102") + ".jsonl"
					row := fmt.Sprintf("{\"t\":%d,\"id\":9007199254740993}\n", ts.Unix())
					src[path] += row
					if offset >= 0 && offset <= 900 {
						want[path] += row
					}
				}
			}
			for path, rows := range src {
				dir := "dpi_history"
				if strings.HasPrefix(path, "self_attrib/") {
					dir = "self_studio"
				}
				writeFileT(t, filepath.Join(s.hncDir, "data", dir, filepath.Base(path)), rows+"{\"mac\":\"unknown_time\"}\n{\n")
			}
			m, entries := getTestExport(t, s, postTestExport(t, s, from, "窗口"))
			if m.TimeRange["from"] != float64(from) || m.TimeRange["to"] != float64(from+900) {
				t.Fatal(m.TimeRange)
			}
			for _, kind := range []string{"stats", "self_attrib"} {
				n, size := 0, 0
				for path := range src {
					if !strings.HasPrefix(path, kind+"/") {
						continue
					}
					got, ok := entries[path]
					if ok != (want[path] != "") || got != want[path] {
						t.Fatalf("%s 实际 %q，应为 %q", path, got, want[path])
					}
					if ok {
						n++
						size += len(got)
					}
				}
				if tr := m.Tracks[kind]; !tr.Included || tr.FileCount != n || tr.BytesTotal != int64(size) || tr.Scope != "timestamp" || tr.SkippedRows < 2 {
					t.Fatalf("%s 清单不符 %+v", kind, tr)
				}
			}
		})
	}
}

func TestExportWindowValidation(t *testing.T) {
	s := exportTestServer(t)
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{"from":"oops","to":1800000000}`, 400},
		{`{"from":1800000000,"to":1800086401}`, 400},
		{`{"from":1800086400,"to":1800000000}`, 200},
		{`{"from":1800000000,"to":1800000000}`, 200},
	} {
		w := httptest.NewRecorder()
		s.apiExport(w, httptest.NewRequest("POST", "/api/export", strings.NewReader(tc.body)))
		if w.Code != tc.code {
			t.Errorf("%s 返回 %d，应为 %d", tc.body, w.Code, tc.code)
		}
	}
}

func TestExportKeepsPublishedFileAfterClockRollback(t *testing.T) {
	for _, count := range []int{1, exportMaxKeepFiles} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			s := exportTestServer(t)
			for i := 0; i < count; i++ {
				p := filepath.Join(s.exportsDir(), fmt.Sprintf("old-%d.zip", i))
				writeFileT(t, p, "old")
				if count == 1 {
					if err := os.Truncate(p, exportMaxKeepBytes); err != nil {
						t.Fatal(err)
					}
				}
				future := time.Now().Add(time.Hour)
				if err := os.Chtimes(p, future, future); err != nil {
					t.Fatal(err)
				}
			}
			getTestExport(t, s, postTestExport(t, s, 1800000000, "保留本次"))
			entries, err := os.ReadDir(s.exportsDir())
			if err != nil {
				t.Fatal(err)
			}
			var total int64
			for _, e := range entries {
				fi, err := e.Info()
				if err != nil {
					t.Fatal(err)
				}
				total += fi.Size()
			}
			if len(entries) > exportMaxKeepFiles || total > exportMaxKeepBytes {
				t.Fatalf("清理后仍有 %d 个文件、%d 字节", len(entries), total)
			}
		})
	}
}

func TestExportSameSecondURLsRemainStable(t *testing.T) {
	s := exportTestServer(t)
	synctest.Test(t, func(t *testing.T) {
		a := postTestExport(t, s, 1800000000, "甲")
		b := postTestExport(t, newServer(s.hncDir), 1800003600, "乙")
		if a.Manifest["generated_at"] != b.Manifest["generated_at"] || a.DownloadURL == b.DownloadURL {
			t.Fatalf("同秒发布 %s、%s", a.DownloadURL, b.DownloadURL)
		}
		for i, res := range []exportResponse{a, b} {
			m, _ := getTestExport(t, s, res)
			if m.TimeRange["from"] != float64(1800000000+i*3600) || strings.Join(m.Notes, "") != []string{"甲", "乙"}[i] {
				t.Fatalf("清单错配 %+v", m)
			}
		}
	})
}

func TestExportPublishRejectsCollisionAndBadOutput(t *testing.T) {
	for _, mode := range []string{"occupied", "empty", "invalid", "too_big"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "hnc-export.zip")
			tmp := path + ".tmp"
			writeFileT(t, tmp, "invalid")
			switch mode {
			case "occupied":
				writeFileT(t, path, "previous")
			case "empty":
				writeFileT(t, tmp, "")
			case "too_big":
				if err := os.Truncate(tmp, exportMaxKeepBytes+1); err != nil {
					t.Fatal(err)
				}
			}
			if n, err := publishExport(tmp, path); err == nil || n != 0 {
				t.Fatalf("无效的发布回执 %d %v", n, err)
			}
			if _, err := os.Stat(tmp); !os.IsNotExist(err) {
				t.Fatalf("临时文件残留 %v", err)
			}
			raw, err := os.ReadFile(path)
			if mode == "occupied" {
				if err != nil || string(raw) != "previous" {
					t.Fatal("覆盖了已有下载")
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("不应发布坏包 %v", err)
			}
		})
	}
}

func TestExportWindowAfterTimeZoneChange(t *testing.T) {
	prev := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = prev })
	for _, tc := range []struct {
		hour, offset int
	}{{1, -8}, {20, 8}} {
		s := exportTestServer(t)
		from := time.Date(2026, 10, 5, tc.hour, 0, 0, 0, time.UTC)
		written := from.In(time.FixedZone("采集时区", tc.offset*3600))
		name := "self_attrib." + written.Format("20060102") + ".jsonl"
		keep := fmt.Sprintf("{\"t\":%d,\"conns\":[]}\n", from.Unix())
		exclude := fmt.Sprintf("{\"t\":%d,\"conns\":[]}\n", from.Unix()-1)
		writeFileT(t, filepath.Join(s.hncDir, "data", "self_studio", name), exclude+keep)
		m, entries := getTestExport(t, s, postTestExport(t, s, from.Unix(), "切换时区"))
		if got := entries["self_attrib/"+name]; got != keep || m.Tracks["self_attrib"].FileCount != 1 {
			t.Errorf("采集时 %s，导出 %s 的内容为 %q，应为 %q", written, name, got, keep)
		}
	}
}

func TestExportListStorageState(t *testing.T) {
	s := exportTestServer(t)
	list := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.apiExportList(w, httptest.NewRequest("GET", "/api/exports", nil))
		return w
	}
	if w := list(); w.Code != 200 || !strings.Contains(w.Body.String(), `"exports":[]`) {
		t.Fatalf("首次导出前的列表 %d %s", w.Code, w.Body)
	}
	writeFileT(t, s.exportsDir(), "目录异常")
	if w := list(); w.Code == 200 || !strings.Contains(w.Body.String(), `"error"`) {
		t.Errorf("目录不可读时误报空表 %d %s", w.Code, w.Body)
	}
	s = exportTestServer(t)
	old := filepath.Join(s.exportsDir(), "hnc-export-old.zip")
	writeFileT(t, old, "旧")
	writeFileT(t, filepath.Join(s.exportsDir(), "hnc-debug-new.tar.gz"), "新")
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	var result struct{ Exports []struct{ Name string } }
	w := list()
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Exports) != 2 || result.Exports[0].Name != "hnc-debug-new.tar.gz" {
		t.Errorf("最近导出未按落盘时间排列 %d %s", w.Code, w.Body)
	}
}
