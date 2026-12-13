// 历史故障全部在 t.TempDir 内制造。请求直接经 httptest 调用 Go handler。
// 对故障基线保留主动解除 FIFO 的退出路径，测试失败时不遗留等待中的读者。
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

func eval620Request(dir string, refresh bool) map[string]any {
	s := &server{hncDir: dir}
	rec := httptest.NewRecorder()
	q := "/api/dpi_eval?days=1"
	if refresh {
		q += "&refresh=1"
	}
	s.apiDPIEval(rec, httptest.NewRequest("GET", q, nil))
	var r map[string]any
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &r) != nil {
		return nil
	}
	return r
}

func eval620Check(t *testing.T, r map[string]any, sample string, count int, fg string, switches int) {
	t.Helper()
	if r["ok"] != true || r["enabled"] != true {
		t.Errorf("请求失败或错误关闭 %v", r)
		return
	}
	f, _ := r["fg_truth"].(map[string]any)
	for _, v := range []struct {
		name   string
		obj    map[string]any
		status string
		n      int
	}{{"samples", r, sample, count}, {"switches_24h", f, fg, switches}} {
		incomplete := v.status == "partial" || v.status == "unavailable"
		why, _ := v.obj["history_reason"].(string)
		if v.obj["history_status"] != v.status || v.obj[v.name] != float64(v.n) || incomplete != (why != "") || strings.Contains(why, "/") {
			t.Errorf("%s 状态=%v 原因=%q 数量=%v，预期 %s/%d", v.name, v.obj["history_status"], why, v.obj[v.name], v.status, v.n)
		}
	}
}

func eval620Paths(dir string, t time.Time) (string, string) {
	date := t.Local().Format("20060102")
	return filepath.Join(dir, "run", "label_samples."+date+".jsonl"), filepath.Join(dir, "run", "self_fg."+date+".jsonl")
}

func eval620Seed(t *testing.T, dir string, now time.Time) {
	t.Helper()
	appendSample(t, dir, now, evalSample{Ts: now.Unix(), Pkg: "com.example", UID: 12000})
	if err := appendSelfFG(dir, now, selfFGRecord{Ts: now.Unix(), Pkg: "com.example", Source: "activities"}); err != nil {
		t.Fatal(err)
	}
}

func TestEvalHistory620FIFO(t *testing.T) {
	for _, kind := range []string{"labels", "foreground", "cache", "map", "rule", "stats"} {
		t.Run(kind, func(t *testing.T) {
			dir := evalDir(t)
			now := time.Now().Add(-time.Minute)
			label, fg := eval620Paths(dir, now)
			path := label
			refresh := true
			switch kind {
			case "foreground":
				path = fg
			case "cache":
				path = filepath.Join(dir, "run", "dpi_eval.json")
				refresh = false
				dpiEvalCache.Store(dpiEvalResult{})
			case "map":
				path = filepath.Join(dir, "data", "pkg_app_map.json")
			case "stats":
				path = filepath.Join(dir, "run", "label_samples.stats.json")
			case "rule":
				path = filepath.Join(dir, "data", "dpi_rules.d", "rule.json")
			}
			if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(path, 0600); err != nil {
				t.Fatal(err)
			}
			done := make(chan map[string]any, 1)
			go func() { done <- eval620Request(dir, refresh) }()
			var r map[string]any
			select {
			case r = <-done:
			case <-time.After(750 * time.Millisecond):
				t.Errorf("%s FIFO 阻塞超过 750 ms，主动释放", kind)
				closer, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0)
				if err != nil {
					t.Fatal(err)
				}
				_ = closer.Close()
				select {
				case r = <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("仍未返回")
				}
			}
			switch kind {
			case "foreground":
				eval620Check(t, r, "empty", 0, "unavailable", 0)
			case "cache":
				eval620Check(t, r, "empty", 0, "empty", 0)
			default:
				eval620Check(t, r, "unavailable", 0, "empty", 0)
			}
		})
	}
}

func TestEvalHistory620Corrupt(t *testing.T) {
	for _, kind := range []string{"broken", "partial", "symlink", "hardlink", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			dir := evalDir(t)
			now := time.Now().Add(-time.Minute)
			a, b := eval620Paths(dir, now)
			valid := fmt.Sprintf("{\"ts\":%d,\"pkg\":\"com.example\",\"uid\":12000,\"source\":\"window\"}\n", now.Unix())
			for i, p := range []string{a, b} {
				var err error
				switch kind {
				case "broken":
					err = os.WriteFile(p, []byte("{\n"), 0600)
				case "partial":
					err = os.WriteFile(p, []byte("{\n"+valid), 0600)
				case "hardlink", "symlink":
					src := filepath.Join(dir, "src-"+filepath.Base(p))
					if err = os.WriteFile(src, []byte(valid), 0600); err != nil {
						t.Fatal(err)
					}
					if kind == "hardlink" {
						err = os.Link(src, p)
					} else {
						err = os.Symlink(src, p)
					}
				case "oversize":
					if err = os.WriteFile(p, []byte(valid), 0600); err != nil {
						t.Fatal(err)
					}
					err = os.Truncate(p, []int64{maxLabelSampleBytes + 1, 4<<20 + 1}[i])
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			r := eval620Request(dir, true)
			if kind == "partial" {
				eval620Check(t, r, "partial", 1, "partial", 1)
			} else {
				eval620Check(t, r, "unavailable", 0, "unavailable", 0)
			}
			if _, err := os.Lstat(dpiEvalPath(dir)); !os.IsNotExist(err) {
				t.Errorf("错误结果不能写入历史缓存 err=%v", err)
			}
			for _, p := range []string{a, b} {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(valid), 0600); err != nil {
					t.Fatal(err)
				}
			}
			eval620Check(t, eval620Request(dir, false), "available", 1, "available", 1)
		})
	}
}

func TestEvalHistory620Cache(t *testing.T) {
	a, b := evalDir(t), evalDir(t)
	now := time.Now().Add(-time.Minute)
	eval620Seed(t, a, now)
	eval620Check(t, eval620Request(a, true), "available", 1, "available", 1)
	eval620Check(t, eval620Request(b, false), "empty", 0, "empty", 0)
	raw, err := os.ReadFile(dpiEvalPath(a))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ensureSelfStudioDir(b); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(dpiEvalPath(b), raw, 0600); err != nil {
		t.Fatal(err)
	}
	dpiEvalCache.Store(dpiEvalResult{})
	eval620Check(t, eval620Request(b, false), "empty", 0, "empty", 0)
	label, _ := eval620Paths(a, now)
	if err = os.WriteFile(label, []byte("{\n"), 0600); err != nil {
		t.Fatal(err)
	}
	eval620Check(t, eval620Request(a, false), "unavailable", 0, "available", 1)
	if err = os.Remove(label); err != nil {
		t.Fatal(err)
	}
	eval620Check(t, eval620Request(a, false), "empty", 0, "available", 1)
}
