package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSelfFGWrite620Reject(t *testing.T) {
	for _, kind := range []string{"fifo", "soft", "hard", "parent", "busy"} {
		t.Run(kind, func(t *testing.T) {
			dir := evalDir(t)
			now := time.Now()
			rec := selfFGRecord{Ts: now.Unix(), Pkg: "com.example", Source: "window"}
			path := selfFGPath(dir, now)
			other := t.TempDir()
			target := filepath.Join(other, filepath.Base(path))
			old := []byte("original\n")
			if err := os.WriteFile(target, old, 0600); err != nil {
				t.Fatal(err)
			}
			if kind != "parent" {
				if _, err := ensureSelfStudioDir(dir); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			switch kind {
			case "fifo":
				err = syscall.Mkfifo(path, 0600)
			case "soft":
				err = os.Symlink(target, path)
			case "hard":
				err = os.Link(target, path)
			case "parent":
				err = os.Symlink(other, filepath.Dir(path))
			case "busy":
				if err = os.WriteFile(path, old, 0600); err != nil {
					t.Fatal(err)
				}
				f, e := os.OpenFile(path, os.O_RDWR, 0)
				if e != nil {
					t.Fatal(e)
				}
				defer f.Close()
				err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
				target = path
			}
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- appendSelfFG(dir, now, rec) }()
			select {
			case err = <-done:
				if err == nil {
					t.Error("目标异常却报告成功")
				}
			case <-time.After(time.Second):
				if kind != "fifo" {
					t.Fatal("写入阻塞")
				}
				reader, e := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0)
				if e != nil {
					t.Fatal(e)
				}
				defer reader.Close()
				select {
				case <-done:
					t.Error("FIFO 写入阻塞超过 1s，需要读端介入")
				case <-time.After(time.Second):
					t.Fatal("仍未释放")
				}
			}
			if b, err := os.ReadFile(target); err != nil || !bytes.Equal(b, old) {
				t.Errorf("修改了非本次目标 %q err=%v", b, err)
			}
			bad := path
			if kind == "parent" {
				bad = filepath.Dir(path)
			}
			if err := os.Remove(bad); err != nil {
				t.Fatal(err)
			}
			if err := appendSelfFG(dir, now, rec); err != nil {
				t.Fatal(err)
			}
			if r := summarizeSelfFG(dir, now); r.Switches24h != 1 || r.HistoryStatus != "available" {
				t.Fatalf("修复后未恢复 %+v", r)
			}
		})
	}
}

func TestSelfFGWrite620Boundary(t *testing.T) {
	dir := evalDir(t)
	now := time.Now()
	first := selfFGRecord{Ts: now.Add(-time.Minute).Unix(), Pkg: "com.previous", Source: "activities"}
	last := selfFGRecord{Ts: now.Unix(), Pkg: "com.next", Source: "window"}
	original, _ := json.Marshal(first)
	if _, err := ensureSelfStudioDir(dir); err != nil {
		t.Fatal(err)
	}
	path := selfFGPath(dir, now)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := appendSelfFG(dir, now, last); err != nil {
		t.Fatal(err)
	}
	if got := summarizeSelfFG(dir, now); got.Switches24h != 2 || got.LastPkg != last.Pkg || got.HistoryStatus != "available" {
		t.Errorf("兼容未换行的旧记录 %+v", got)
	}
	if err := os.Truncate(path, selfFGMaxDayBytes-1); err != nil {
		t.Fatal(err)
	}
	if err := appendSelfFG(dir, now, last); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Size() != selfFGMaxDayBytes-1 {
		t.Fatalf("超过原有日上限 %v err=%v", st, err)
	}
}

func TestSelfFGWrite620Sweep(t *testing.T) {
	dir := evalDir(t)
	now := time.Date(2026, 9, 12, 12, 0, 0, 0, time.Local)
	target := t.TempDir()
	if err := os.Symlink(target, selfStudioDir(dir)); err != nil {
		t.Fatal(err)
	}
	paths := []string{
		filepath.Join(target, "self_fg.20260701.jsonl"),
		filepath.Join(dir, "run", "self_fg.20260230.jsonl"),
		filepath.Join(dir, "run", "self_fg.20260801.jsonl"),
	}
	for _, p := range paths {
		if err := os.WriteFile(p, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(paths[2], filepath.Join(target, "other")); err != nil {
		t.Fatal(err)
	}
	sweepSelfFG(dir, now)
	for _, p := range paths {
		if b, err := os.ReadFile(p); err != nil || string(b) != "keep" {
			t.Errorf("越界清理 %s err=%v", p, err)
		}
	}
}

func TestSelfFGWrite620Empty(t *testing.T) {
	dir := evalDir(t)
	now := time.Now()
	for _, r := range []selfFGRecord{{Ts: now.Unix()}, {Pkg: "com.example"}, {Ts: now.Unix(), Pkg: " "}} {
		if err := appendSelfFG(dir, now, r); err == nil {
			t.Error("不能把无效探测结果记为成功")
		}
	}
	if _, err := os.Lstat(selfStudioDir(dir)); !os.IsNotExist(err) {
		t.Errorf("无合格记录时创建了工坊目录 err=%v", err)
	}
	flag := filepath.Join(dir, "run", "self_capture.enabled")
	if err := os.Remove(flag); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "data"), flag); err != nil {
		t.Fatal(err)
	}
	if selfFGEnabled(dir) {
		t.Error("非常规开关不应启动采集")
	}
}
