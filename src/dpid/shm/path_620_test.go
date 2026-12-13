//go:build linux

package shm

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSnapshotPath620Aliases(t *testing.T) {
	for _, tc := range []struct {
		name string
		link func(string, string) error
	}{
		{"hard", os.Link}, {"symbolic", os.Symlink},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			target := filepath.Join(d, "foreign")
			path := FilePath(d)
			original := []byte("unrelated content\n")
			if err := os.WriteFile(target, original, 0600); err != nil {
				t.Fatal(err)
			}
			if err := tc.link(target, path); err != nil {
				t.Fatal(err)
			}
			if w, err := OpenWriter(d); err == nil {
				w.Close()
				t.Error("writer accepted alias")
			}
			if b, err := os.ReadFile(target); err != nil || !bytes.Equal(b, original) {
				t.Errorf("target changed len=%d err=%v", len(b), err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			w, err := OpenWriterPath(target, false)
			if err != nil {
				t.Fatal(err)
			}
			w.Close()
			if err := tc.link(target, path); err != nil {
				t.Fatal(err)
			}
			if r, err := OpenReader(d); err == nil {
				r.Close()
				t.Error("reader accepted alias")
			}
		})
	}
}

func TestSnapshotPath620FIFO(t *testing.T) {
	d := t.TempDir()
	path := FilePath(d)
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		r, err := OpenReader(d)
		if r != nil {
			r.Close()
		}
		done <- err
	}()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("unexpected pipe acceptance")
		}
	case <-time.After(time.Second):
		peer, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0)
		if err == nil {
			defer peer.Close()
		}
		t.Fatal("opening a pipe must never wait for a peer")
	}
}

func TestSnapshotPath620Generation(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		d := t.TempDir()
		p := FilePath(d)
		w, err := OpenWriterPath(p, fallback)
		if err != nil {
			t.Fatal(err)
		}
		before := w.Seq()
		if err := os.Rename(p, p+".old"); err != nil {
			t.Fatal(err)
		}
		next, err := OpenWriterPath(p, fallback)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Write(MonotonicNs(), 20, 4, nil); err == nil || w.Seq() != before {
			t.Errorf("old writer reported a successful update, fallback=%t, seq=%d", fallback, w.Seq())
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if err := next.Write(MonotonicNs(), 42, 5, nil); err != nil {
			t.Fatal(err)
		}
		if err := next.Close(); err != nil {
			t.Fatal(err)
		}
		r, err := OpenReaderPath(p, fallback)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := r.Read()
		r.Close()
		if err != nil || snap.Header.ActiveFlows != 42 {
			t.Fatalf("new snapshot %v %v", snap.Header, err)
		}
	}
}

// 只在子进程中触发旧映射的文件截短，主测试进程不接触该映射。
func TestSnapshotPath620Truncated(t *testing.T) {
	if os.Getenv("HNC_SHM_SHORT_TEST") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSnapshotPath620Truncated$", "-test.timeout=10s")
		cmd.Env = append(os.Environ(), "HNC_SHM_SHORT_TEST=1")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child exited %v: %s", err, b)
		}
		return
	}
	dir := t.TempDir()
	w, err := OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	r, err := OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := os.Truncate(FilePath(dir), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(); err == nil {
		t.Fatal("stale reader reported success")
	}
	if err := w.Write(MonotonicNs(), 10, 0, nil); err == nil {
		t.Fatal("truncated writer reported success")
	}
}
