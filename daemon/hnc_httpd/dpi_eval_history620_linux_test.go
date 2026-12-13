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

func TestEvalHistory620Generation(t *testing.T) {
	dir := evalDir(t)
	now := time.Now().Add(-time.Minute)
	eval620Seed(t, dir, now)
	label, _ := eval620Paths(dir, now)
	var h evalHistory
	present, ok := h.scan(label, maxLabelSampleBytes, func(line []byte) bool {
		next := label + ".new"
		if err := os.WriteFile(next, append(append([]byte(nil), line...), '\n'), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, label); err != nil {
			t.Fatal(err)
		}
		return true
	})
	if !present || ok || h.reason != "changed" {
		t.Fatalf("读取中同长度换代必须放弃旧条目 present=%t ok=%t reason=%s", present, ok, h.reason)
	}
	primary := filepath.Join(selfStudioDir(dir), filepath.Base(label))
	if err := os.WriteFile(primary, []byte("{\n"), 0600); err != nil {
		t.Fatal(err)
	}
	eval620Check(t, eval620Request(dir, true), "unavailable", 0, "available", 1)
	if err := os.Remove(primary); err != nil {
		t.Fatal(err)
	}
	eval620Check(t, eval620Request(dir, false), "available", 1, "available", 1)
}

func TestEvalHistory620Busy(t *testing.T) {
	dir := evalDir(t)
	now := time.Now().Add(-time.Minute)
	eval620Seed(t, dir, now)
	eval620Check(t, eval620Request(dir, true), "available", 1, "available", 1)
	path, _ := eval620Paths(dir, now)
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	eval620Check(t, eval620Request(dir, true), "unavailable", 0, "available", 1)
	eval620Check(t, eval620Request(dir, false), "unavailable", 0, "available", 1)
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	eval620Check(t, eval620Request(dir, false), "available", 1, "available", 1)
}

func TestEvalHistory620Clock(t *testing.T) {
	dir := evalDir(t)
	at := time.Date(2026, 6, 1, 14, 30, 0, 0, time.Local)
	eval620Seed(t, dir, at)
	if r := evalCompute(dir, 1, at); r.HistoryStatus != "available" || r.Samples != 1 {
		t.Fatal("首次评估未取得样本")
	}
	for _, disk := range []bool{false, true} {
		if disk {
			dpiEvalCache.Store(dpiEvalResult{})
		}
		r := evalGet(dir, 1, false, at.Add(time.Minute))
		if r.GeneratedAt != at.Unix() || r.Samples != 1 {
			t.Errorf("健康缓存未复用 disk=%t", disk)
		}
	}
	later := at.Add(dpiEvalCacheTTL + time.Second)
	if r := evalGet(dir, 1, false, later); r.GeneratedAt != later.Unix() {
		t.Errorf("过期结果被复用 %d", r.GeneratedAt)
	}
	if r := evalGet(dir, 1, false, at.Add(-time.Minute)); r.Samples != 0 || r.HistoryStatus != "empty" {
		t.Errorf("时钟回退后复用未来的结果 %d", r.Samples)
	}
	if err := os.Remove(filepath.Join(dir, "run", "self_capture.enabled")); err != nil {
		t.Fatal(err)
	}
	if r := evalGet(dir, 1, false, later); r.Enabled || r.Samples != 0 {
		t.Error("开关关闭后仍复用已开启的快照")
	}
}

func TestEvalHistory620IncompleteFields(t *testing.T) {
	now := time.Now().Add(-time.Minute)
	for _, test := range []struct {
		name, row string
		want      string
		skipped   int
	}{
		{"missing", "\"pkg\":\"com.example\"", "unavailable", 0},
		{"null", "\"pkg\":\"com.example\",\"uid\":null", "unavailable", 0},
		{"negative", "\"pkg\":\"com.example\",\"uid\":-1", "unavailable", 0},
		{"blank", "\"pkg\":\"  \",\"uid\":12000", "unavailable", 0},
		{"root", "\"pkg\":\"com.example\",\"uid\":0", "empty", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := evalDir(t)
			path, _ := eval620Paths(dir, now)
			line := fmt.Sprintf("{\"ts\":%d,%s}\n", now.Unix(), test.row)
			if err := os.WriteFile(path, []byte(line), 0600); err != nil {
				t.Fatal(err)
			}
			r := eval620Request(dir, true)
			eval620Check(t, r, test.want, 0, "empty", 0)
			if r["skipped_system"] != float64(test.skipped) {
				t.Errorf("跳过系统 UID 数量 %v，预期 %d", r["skipped_system"], test.skipped)
			}
		})
	}
	t.Run("foreground", func(t *testing.T) {
		dir := evalDir(t)
		_, path := eval620Paths(dir, now)
		line := fmt.Sprintf("{\"ts\":%d,\"pkg\":\"  \",\"source\":\"window\"}\n", now.Unix())
		if err := os.WriteFile(path, []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
		eval620Check(t, eval620Request(dir, true), "empty", 0, "unavailable", 0)
	})
}
