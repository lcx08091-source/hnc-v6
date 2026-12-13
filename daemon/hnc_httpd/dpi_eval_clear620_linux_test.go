package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func eval620ClearCheck(t *testing.T, r actionResp, status, data, run string) {
	t.Helper()
	success := status == "verified"
	httpStatus := 500
	if success {
		httpStatus = 200
	}
	if r.OK != success || r.Status != status || r.Steps["cache"] != "verified" || r.Steps["data"] != data || r.Steps["run"] != run ||
		!success && r.Error != "dpi_eval_clear_incomplete" || actionHTTPStatus(r) != httpStatus {
		t.Errorf("清空响应 %+v，预期 %s data=%s run=%s，HTTP %d", r, status, data, run, httpStatus)
	}
}

func TestEvalClear620Retry(t *testing.T) {
	dir := evalDir(t)
	at := time.Now().Add(-time.Minute)
	eval620Seed(t, dir, at)
	eval620Check(t, eval620Request(dir, true), "available", 1, "available", 1)
	path, _ := eval620Paths(dir, at)
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	eval620ClearCheck(t, actionDPIEvalClear(dir), "partial", "verified", "failed")
	if _, err := os.Stat(path); err != nil {
		t.Errorf("在写条目被移除 %v", err)
	}
	if _, err := os.Stat(dpiEvalPath(dir)); !os.IsNotExist(err) {
		t.Errorf("磁盘缓存未清理 %v", err)
	}
	if _, err := os.Stat(selfFGPath(dir, at)); !os.IsNotExist(err) {
		t.Errorf("前台文件未清理 %v", err)
	}
	eval620Check(t, eval620Request(dir, false), "unavailable", 0, "empty", 0)
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		eval620ClearCheck(t, actionDPIEvalClear(dir), "verified", "verified", "verified")
	}
	eval620Check(t, eval620Request(dir, false), "empty", 0, "empty", 0)
}

func TestEvalClear620Scope(t *testing.T) {
	dir := evalDir(t)
	run := filepath.Join(dir, "run")
	other := t.TempDir()
	if err := os.Symlink(other, selfStudioDir(dir)); err != nil {
		t.Fatal(err)
	}
	protected := []string{
		filepath.Join(other, "self_fg.20260907.jsonl"),
		filepath.Join(run, "label_samples.20260230.jsonl"),
		filepath.Join(run, "self_fg.user.jsonl"),
		filepath.Join(run, "label_samples.20261231.jsonl"),
	}
	for _, p := range protected {
		if err := os.WriteFile(p, []byte("owned elsewhere"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(protected[3], filepath.Join(other, "hard")); err != nil {
		t.Fatal(err)
	}
	soft := filepath.Join(run, "label_samples.20261201.capped")
	if err := os.Symlink(protected[0], soft); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(run, "label_samples.stats.json")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	eval620ClearCheck(t, actionDPIEvalClear(dir), "failed", "failed", "failed")
	good := filepath.Join(run, "self_fg.20261213.jsonl")
	if err := os.WriteFile(good, []byte("owned"), 0600); err != nil {
		t.Fatal(err)
	}
	eval620ClearCheck(t, actionDPIEvalClear(dir), "partial", "failed", "partial")
	if _, err := os.Stat(good); !os.IsNotExist(err) {
		t.Errorf("合法旧版记录未清理 %v", err)
	}
	for _, p := range append(protected, soft, fifo) {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("清理了未授权路径 %s %v", p, err)
		}
	}
	if !selfFGEnabled(dir) {
		t.Error("不应修改采集开关")
	}
}

func TestEvalClear620OldLayout(t *testing.T) {
	dir := evalDir(t)
	files := []string{"label_samples.stats.json", "self_fg.20260228.jsonl", "label_samples.20260301.capped", "label_samples.20260301.jsonl", "dpi_eval.json"}
	for _, name := range files {
		if err := os.WriteFile(filepath.Join(dir, "run", name), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	eval620ClearCheck(t, actionDPIEvalClear(dir), "verified", "verified", "verified")
	for _, name := range files {
		if _, err := os.Lstat(filepath.Join(dir, "run", name)); !os.IsNotExist(err) {
			t.Errorf("旧版 %s 未清理", name)
		}
	}
	if _, err := os.Lstat(selfStudioDir(dir)); !os.IsNotExist(err) {
		t.Errorf("空目录不应新创建 %v", err)
	}
}

func TestEvalClear620InFlight(t *testing.T) {
	dir := evalDir(t)
	now := time.Now().Add(-time.Minute)
	eval620Seed(t, dir, now)
	evalRequests.RLock()
	r := actionDPIEvalClear(dir)
	evalRequests.RUnlock()
	if r.OK || r.Status != "failed" || r.Error != "conflict" || actionHTTPStatus(r) != 409 || r.Steps["cache"] != "skipped" || r.Steps["data"] != "skipped" || r.Steps["run"] != "skipped" {
		t.Fatalf("读取中的清空应明确拒绝 %+v", r)
	}
	eval620Check(t, eval620Request(dir, true), "available", 1, "available", 1)
	eval620ClearCheck(t, actionDPIEvalClear(dir), "verified", "verified", "verified")
}

func TestEvalClear620ChangedFile(t *testing.T) {
	dir := evalDir(t)
	now := time.Now().Add(-time.Minute)
	eval620Seed(t, dir, now)
	label, _ := eval620Paths(dir, now)
	old, err := os.Stat(label)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Dir(label))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	raw, err := os.ReadFile(label)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(label+".new", raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(label+".new", label); err != nil {
		t.Fatal(err)
	}
	if removeEvalFile(root, filepath.Dir(label), old) {
		t.Error("误报已删除旧代文件")
	}
	if _, err = os.Stat(label); err != nil {
		t.Error("同名新代次必须保留")
	}
}
