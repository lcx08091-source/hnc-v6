package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hnc.io/dpid/shm"
)

func TestShmPublisher620ReopensAndBacksOff(t *testing.T) {
	dir := t.TempDir()
	path := shm.FilePath(dir)
	target := filepath.Join(dir, "unchanged")
	original := []byte("ordinary configuration")
	if err := os.WriteFile(target, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	p := shmPublisher{runDir: dir}
	defer p.close()
	now := time.Unix(1790000000, 0)
	calls := 0
	flows := uint32(9)
	sample := func(w *shm.Writer) error {
		calls++
		return w.WriteWithHostFlows(shm.MonotonicNs(), flows, 3, 6, 0, nil)
	}
	// 虚拟推进重试时钟。开机目录失效时立即失败，频繁事件不能增加重开次数。
	for _, seconds := range []int{1, 2, 4, 8, 16, 32, 60, 60} {
		if sent, err := p.flush(now, sample); sent || err == nil {
			t.Fatalf("accepted unsafe path, err=%v", err)
		}
		now = now.Add(time.Duration(seconds) * time.Second)
		for range 50 {
			if sent, err := p.flush(now.Add(-1), sample); sent || err != nil {
				t.Fatal("ignored cooldown", sent, err)
			}
		}
	}
	if b, err := os.ReadFile(target); err != nil || !bytes.Equal(b, original) || calls != 0 {
		t.Fatal("unexpected write", err, calls)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	verify := func() {
		t.Helper()
		if sent, err := p.flush(now, sample); !sent || err != nil {
			t.Fatal(sent, err)
		}
		r, err := shm.OpenReader(dir)
		if err != nil {
			t.Fatal(err)
		}
		s, err := r.Read()
		r.Close()
		if err != nil || s.Header.ActiveFlows != flows || s.Header.HostFlows != 3 || s.Header.TotalLeaks != 6 {
			t.Fatalf("readback %+v err=%v", s.Header, err)
		}
	}
	verify()
	old := p.writer
	if err := os.Rename(path, path+".previous"); err != nil {
		t.Fatal(err)
	}
	flows = 32
	verify()
	if err := old.Write(shm.MonotonicNs(), 88, 0, nil); !errors.Is(err, shm.ErrClosed) {
		t.Fatal("didn't close old generation", err)
	}
	if err := os.Truncate(path, 512); err != nil {
		t.Fatal(err)
	}
	flows = 52
	verify()
	if err := p.close(); err != nil {
		t.Fatal(err)
	}
	if err := p.close(); err != nil {
		t.Fatal(err)
	}
}

func TestShmPublisher620WriteFailure(t *testing.T) {
	p := shmPublisher{runDir: t.TempDir()}
	defer p.close()
	now := time.Now()
	failed := errors.New("storage temporarily unavailable")
	runs := 0
	fn := func(w *shm.Writer) error {
		runs++
		if runs == 1 {
			return failed
		}
		return w.Write(shm.MonotonicNs(), 1, 0, nil)
	}
	if ok, err := p.flush(now, fn); ok || !errors.Is(err, failed) || p.writer != nil {
		t.Fatal(ok, err)
	}
	if ok, err := p.flush(now.Add(time.Millisecond*900), fn); ok || err != nil || runs != 1 {
		t.Fatal(ok, err, runs)
	}
	if ok, err := p.flush(now.Add(time.Second), fn); !ok || err != nil || runs != 2 {
		t.Fatal(ok, err, runs)
	}
}
