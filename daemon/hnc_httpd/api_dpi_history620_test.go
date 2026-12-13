package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func historyAPIFixture620(t testing.TB) (*server, string, time.Time) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "data", "dpi_history")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	return &server{hncDir: root}, dir, time.Date(2026, 12, 10, 11, 55, 0, 0, time.UTC)
}
func historyRow620(at time.Time, up, down uint64) string {
	return fmt.Sprintf(`{"t":%d,"mac":"aa:bb:cc:dd:ee:02","app_id":"video","app":"video","cat":"media","tx":%d,"rx":%d}`+"\n", at.Unix(), up, down)
}
func putHistory620(t testing.TB, dir string, when time.Time, text string) string {
	t.Helper()
	name := filepath.Join(dir, "stats."+when.UTC().Format("20060102")+".jsonl")
	if err := os.WriteFile(name, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestDPIHistoryEvidence620(t *testing.T) {
	for _, c := range []struct {
		kind, state, reason string
		count               int
		tx                  uint64
	}{
		{"empty", "empty", "no_samples", 0, 0},
		{"zero", "available", "", 1, 0},
		{"healthy", "available", "", 2, 80},
		{"broken_row", "partial", "invalid_row", 1, 40},
		{"overflow", "partial", "invalid_row", 1, 40},
		{"broken_file", "unavailable", "invalid_row", 0, 0},
		{"stopped_writer", "unavailable", "writer_failed", 0, 0},
		{"writer_failure", "partial", "writer_failed", 1, 40},
		{"unsafe_path", "unavailable", "read_failed", 0, 0},
		{"bad_alias", "unavailable", "aliases_unavailable", 0, 0},
		{"duplicate_counter", "partial", "invalid_row", 1, 40},
		{"overlong", "partial", "truncated", 1, 40},
	} {
		t.Run(c.kind, func(t *testing.T) {
			s, dir, now := historyAPIFixture620(t)
			line := historyRow620(now, 40, 15)
			switch c.kind {
			case "zero":
				putHistory620(t, dir, now, historyRow620(now, 0, 0))
			case "healthy":
				putHistory620(t, dir, now, line+line)
			case "broken_row":
				putHistory620(t, dir, now, "bad\n"+line)
			case "overflow":
				putHistory620(t, dir, now, line+historyRow620(now, ^uint64(0), 50))
			case "broken_file":
				putHistory620(t, dir, now, "bad\n")
			case "stopped_writer", "writer_failure":
				if c.kind == "writer_failure" {
					putHistory620(t, dir, now, line)
				}
				writeFileT(t, filepath.Join(dir, "stats.write_err"), now.Format(time.RFC3339)+": write failed\n")
			case "bad_alias":
				putHistory620(t, dir, now, line)
				writeFileT(t, macAliasesPath(s.hncDir), "{")
			case "duplicate_counter":
				putHistory620(t, dir, now, line+strings.Replace(line, `"tx":40`, `"tx":0,"tx":40`, 1))
			case "unsafe_path":
				bad := putHistory620(t, t.TempDir(), now, line)
				if err := os.Symlink(bad, filepath.Join(dir, filepath.Base(bad))); err != nil {
					t.Fatal(err)
				}
			case "overlong":
				putHistory620(t, dir, now, line+strings.Repeat("z", 300*1024))
			}
			rec := httptest.NewRecorder()
			s.apiDPIHistoryAt(rec, httptest.NewRequest("GET", "/api/dpi_history?days=1&raw=1", nil), now)
			var got struct {
				OK      bool
				Status  string `json:"history_status"`
				Reason  string `json:"history_reason"`
				Samples int    `json:"sample_count"`
				TX      uint64 `json:"total_tx"`
				Raw     []histRow
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if !got.OK || got.Status != c.state || got.Reason != c.reason || got.Samples != c.count || got.TX != c.tx || len(got.Raw) != c.count || got.Raw == nil {
				t.Fatalf("%s 返回 %+v", c.kind, got)
			}
		})
	}
}

func TestDPIHistoryNoSpecialFiles620(t *testing.T) {
	s, dir, now := historyAPIFixture620(t)
	date := now.Format("20060102")
	pipe := filepath.Join(dir, "stats."+date+".jsonl")
	if err := syscall.Mkfifo(pipe, 0600); err != nil {
		t.Fatal(err)
	}
	putHistory620(t, filepath.Join(s.hncDir, "run"), now, historyRow620(now, 5, 1))
	if path, ok := resolveStatsJSONLPath(s.hncDir, date); ok {
		t.Fatal("异常主目录下不能打开管道或回落到旧数据", path)
	}
	if err := os.Remove(pipe); err != nil {
		t.Fatal(err)
	}
	target := putHistory620(t, t.TempDir(), now, historyRow620(now, 5, 1))
	if err := os.Link(target, pipe); err != nil {
		t.Fatal(err)
	}
	if path, ok := resolveStatsJSONLPath(s.hncDir, date); ok {
		t.Fatal("接受了硬链接", path)
	}
}

func BenchmarkDPIHistoryWindow620(b *testing.B) {
	s, dir, now := historyAPIFixture620(b)
	for day := 0; day < 4; day++ {
		at := now.AddDate(0, 0, -day)
		putHistory620(b, dir, at, strings.Repeat(historyRow620(at, 41, 307), 4000))
	}
	request := httptest.NewRequest("GET", "/api/dpi_history?days=4", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		s.apiDPIHistoryAt(rec, request, now)
		var got struct {
			Samples int    `json:"sample_count"`
			TX      uint64 `json:"total_tx"`
			RX      uint64 `json:"total_rx"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Samples != 16000 || got.TX != 16000*41 || got.RX != 16000*307 {
			b.Fatalf("合计错误 %+v %v", got, err)
		}
	}
}

func TestDPIHistoryRawMultipleChunks620(t *testing.T) {
	s, dir, now := historyAPIFixture620(t)
	putHistory620(t, dir, now, strings.Repeat(historyRow620(now, 23, 71), 512))
	rec := httptest.NewRecorder()
	s.apiDPIHistoryAt(rec, httptest.NewRequest("GET", "/api/dpi_history?raw=1", nil), now)
	var got struct {
		Raw    []histRow
		Total  uint64 `json:"total_tx"`
		Status string `json:"history_status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Raw) != 512 || got.Total != 512*23 || got.Status != "available" {
		t.Fatalf("多段原始记录响应不完整，行数 %d 总量 %d 状态 %s 错误 %v", len(got.Raw), got.Total, got.Status, err)
	}
}
