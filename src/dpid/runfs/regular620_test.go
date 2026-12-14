//go:build unix

package runfs

import (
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
