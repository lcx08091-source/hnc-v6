//go:build unix

package runfs

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// 在首次 Lstat 与 open 之间精确发布新回执，不依赖调度器撞中窗口。
func TestPublishedSnapshot620(t *testing.T) {
	for _, kind := range []string{"rename", "in-place", "missing", "oversize", "old-oversize", "hardlink", "symlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "receipt")
			put := func(name, value string) {
				t.Helper()
				if err := os.WriteFile(name, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			initial := "old"
			if kind == "old-oversize" {
				initial = "too large"
			}
			put(path, initial)
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			next := path + ".new"
			switch kind {
			case "missing":
				err = os.Remove(path)
			case "in-place":
				put(path, "edit")
			case "symlink":
				put(next+".target", "new")
				err = os.Symlink(next+".target", next)
			case "hardlink":
				put(next+".target", "new")
				err = os.Link(next+".target", next)
			case "fifo":
				err = syscall.Mkfifo(next, 0600)
			case "oversize":
				put(next, "too large")
			default:
				put(next, "new")
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind != "missing" && kind != "in-place" {
				if err := os.Rename(next, path); err != nil {
					t.Fatal(err)
				}
			}
			const limit = 4
			if b, err := ReadRegularTail(path, before, limit); err == nil || b != nil {
				t.Fatal("pinned reader followed a changed file")
			}
			got, err := readPublished(path, before, limit)
			if kind == "rename" {
				if err != nil || string(got) != "new" {
					t.Fatalf("replacement = %q, err = %v", got, err)
				}
			} else if err == nil || got != nil {
				t.Fatalf("accepted %s: %q", kind, got)
			}
		})
	}
}

func TestAtomicCollisionPreservesOldTemp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	stale := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), tempSequence.Load()+1)
	if err := os.WriteFile(stale, []byte("prior"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(path, []byte("current"), 0644, true); err != nil {
		t.Error(err)
	}
	for name, want := range map[string]string{stale: "prior", path: "current"} {
		if got, err := os.ReadFile(name); err != nil || string(got) != want {
			t.Errorf("%s=%q %v, want %q", name, got, err, want)
		}
	}
}

// 两次独占创建都遇到占用时，旧目标和已有临时文件应完整保留，错误应可重试。
func TestAtomicCollisionBothAttempts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	files := map[string]string{path: "saved"}
	seq := tempSequence.Load()
	for i := uint64(1); i <= 2; i++ {
		files[fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), seq+i)] = fmt.Sprintf("old-%d", i)
	}
	for p, b := range files {
		if err := os.WriteFile(p, []byte(b), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteAtomic(path, []byte("new"), 0600, true); !os.IsExist(err) {
		t.Fatalf("写入冲突未传给调用方 %v", err)
	}
	for p, b := range files {
		if got, err := os.ReadFile(p); err != nil || string(got) != b {
			t.Errorf("冲突后文件异常 %q %q %v", p, got, err)
		}
	}
	if err := WriteAtomic(path, []byte("retry"), 0600, true); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "retry" {
		t.Fatalf("重试未提交 %q %v", b, err)
	}
}
